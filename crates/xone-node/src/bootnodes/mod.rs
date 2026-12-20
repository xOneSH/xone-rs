//! Built-in bootnodes of the XDC networks, so a node started directly (no wrapper,
//! no repository checkout) finds seed peers. Used only when the operator gave no `--bootnodes`,
//! discovery is on (or the network runs without it, QNet) and peers are allowed; a custom chain (any
//! genesis other than a built-in one) never inherits them.
//!
//! Every XDC list but QNet's starts with the `seed.xdc.dev` nodes of that network, so a fresh node
//! finds peers in seconds; the upstream lists follow as the fallback. The name is resolved when
//! discovery starts, and a name that does not resolve is skipped.
//!
//! The lists are the reviewed files `ops/bootnodes/*.txt` the launcher already uses (one source
//! of truth; each names its upstream commit), embedded at build time.

use alloy_primitives::B256;
use xone_chainspec::{EthereumNetwork, Network};

const MAINNET: &str = include_str!("../../../../ops/bootnodes/xdcmainnet.txt");
const APOTHEM: &str = include_str!("../../../../ops/bootnodes/apothem.txt");
const DEVNET: &str = include_str!("../../../../ops/bootnodes/xdcdevnet.txt");
const NET2040: &str = include_str!("../../../../ops/bootnodes/net2040.txt");
const QNET: &str = include_str!("../../../../ops/bootnodes/qnet.txt");
const ETH_MAINNET: &str = include_str!("ethereum/mainnet.txt");
const ETH_SEPOLIA: &str = include_str!("ethereum/sepolia.txt");
const ETH_HOODI: &str = include_str!("ethereum/hoodi.txt");
const V5_MAINNET: &str = include_str!("ethereum/v5-mainnet.txt");
const V5_SEPOLIA: &str = include_str!("ethereum/v5-sepolia.txt");
const V5_HOODI: &str = include_str!("ethereum/v5-hoodi.txt");

fn lines(s: &'static str) -> Vec<&'static str> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn genesis_of(n: Network) -> Option<B256> {
    n.genesis().ok()?.hash(&n.spec()).ok()
}

/// The built-in seed list of a named network (`xone p2p check --network`).
pub fn of(n: Network) -> Vec<&'static str> {
    genesis_of(n).map_or_else(Vec::new, |g| defaults(n.spec().chain_id, g))
}

/// The built-in seed list of the chain with this network id and genesis hash; empty for any
/// other chain. Both must match, so a private chain reusing chain id 50 or 51 gets nothing.
pub fn defaults(network_id: u64, genesis: B256) -> Vec<&'static str> {
    if let Some(eth) = match network_id {
        1 => Some((EthereumNetwork::Mainnet, ETH_MAINNET)),
        11_155_111 => Some((EthereumNetwork::Sepolia, ETH_SEPOLIA)),
        560_048 => Some((EthereumNetwork::Hoodi, ETH_HOODI)),
        _ => None,
    } {
        return if eth.0.official_genesis_hash() == genesis {
            lines(eth.1)
        } else {
            vec![]
        };
    }
    let (net, list) = match network_id {
        50 => (Network::Mainnet, MAINNET),
        51 => (Network::Apothem, APOTHEM),
        5551 => (Network::Devnet, DEVNET),
        2040 => (Network::Net2040, NET2040),
        xone_chainspec::QNET_CHAIN_ID => (Network::Qnet, QNET),
        _ => return vec![],
    };
    if genesis_of(net) == Some(genesis) {
        lines(list)
    } else {
        vec![]
    }
}

/// The discv5 boot ENRs (geth `V5Bootnodes` role) of an Ethereum network, when the network id
/// and the genesis hash both match; empty for the XDC networks and any custom chain.
pub fn v5_enrs(network_id: u64, genesis: B256) -> Vec<&'static str> {
    EthereumNetwork::ALL
        .into_iter()
        .find(|n| n.chain_id() == network_id && n.official_genesis_hash() == genesis)
        .map_or_else(Vec::new, |n| {
            lines(match n {
                EthereumNetwork::Mainnet => V5_MAINNET,
                EthereumNetwork::Sepolia => V5_SEPOLIA,
                EthereumNetwork::Hoodi => V5_HOODI,
            })
        })
}

/// geth `params.KnownDNSNetwork` signing key of the ethdisco.net trees (EIP-1459).
const ETHDISCO: &str = "enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@";

/// The default DNS discovery trees: the `all.<network>.ethdisco.net` tree that geth
/// `KnownDNSNetwork` uses for an Ethereum network, when the network id and the genesis hash both
/// match. Empty for the XDC networks and any custom chain.
pub fn dns_trees(network_id: u64, genesis: B256) -> Vec<String> {
    EthereumNetwork::ALL
        .into_iter()
        .filter(|n| n.chain_id() == network_id && n.official_genesis_hash() == genesis)
        .map(|n| format!("{ETHDISCO}all.{}.ethdisco.net", n.name()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enode::Enode;

    #[test]
    fn public_networks_have_parseable_seeds_and_custom_chains_none() {
        for (id, n) in [(50, Network::Mainnet), (51, Network::Apothem)] {
            let g = genesis_of(n).unwrap();
            let l = defaults(id, g);
            assert!(l.len() > 10, "{id}");
            for e in l {
                e.parse::<Enode>().unwrap_or_else(|x| panic!("{e}: {x}"));
            }
            assert!(defaults(id, B256::ZERO).is_empty());
            assert!(defaults(1337, g).is_empty());
        }
        for net in EthereumNetwork::ALL {
            let g = net.official_genesis_hash();
            let l = defaults(net.chain_id(), g);
            assert!(!l.is_empty(), "{}", net.name());
            for e in &l {
                e.parse::<Enode>().unwrap_or_else(|x| panic!("{e}: {x}"));
            }
            assert!(defaults(net.chain_id(), B256::ZERO).is_empty());
        }
        // every XDC network leads with its seed.xdc.dev node(s).
        for (id, n) in [
            (50, Network::Mainnet),
            (51, Network::Apothem),
            (5551, Network::Devnet),
            (2040, Network::Net2040),
        ] {
            let l = defaults(id, genesis_of(n).unwrap());
            let first: Enode = l[0].parse().unwrap();
            assert_eq!(first.host, "seed.xdc.dev", "{id}");
            assert_eq!(of(n), l);
            assert!(defaults(id, B256::ZERO).is_empty());
        }
        assert!(of(Network::Devnet551).is_empty());
        // QNet: its public peers, dialled directly (its nodes run no discovery); the count is not pinned,
        // the public list may carry fewer peers than the private one
        let q = of(Network::Qnet);
        assert!(!q.is_empty());
        for e in q {
            e.parse::<Enode>().unwrap_or_else(|x| panic!("{e}: {x}"));
        }
        // XDC chain 50 must not receive Ethereum mainnet seeds.
        assert!(defaults(50, EthereumNetwork::Mainnet.official_genesis_hash()).is_empty());
    }

    #[test]
    fn ethereum_networks_have_parseable_v5_enrs_and_others_none() {
        for net in EthereumNetwork::ALL {
            let l = v5_enrs(net.chain_id(), net.official_genesis_hash());
            assert!(!l.is_empty(), "{}", net.name());
            for e in l {
                e.parse::<discv5::Enr>()
                    .unwrap_or_else(|x| panic!("{e}: {x}"));
            }
            assert!(v5_enrs(net.chain_id(), B256::ZERO).is_empty());
        }
        assert!(v5_enrs(50, genesis_of(Network::Mainnet).unwrap()).is_empty());
    }

    #[test]
    fn ethereum_networks_default_to_the_ethdisco_tree_and_xdc_to_none() {
        for net in EthereumNetwork::ALL {
            let t = dns_trees(net.chain_id(), net.official_genesis_hash());
            assert_eq!(
                t,
                vec![format!(
                    "enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.{}.ethdisco.net",
                    net.name()
                )]
            );
            xone_net::enrtree::parse_url(&t[0]).unwrap();
            assert!(dns_trees(net.chain_id(), B256::ZERO).is_empty());
        }
        for (id, n) in [(50, Network::Mainnet), (51, Network::Apothem)] {
            assert!(dns_trees(id, genesis_of(n).unwrap()).is_empty());
        }
        assert!(dns_trees(50, EthereumNetwork::Mainnet.official_genesis_hash()).is_empty());
    }
}
