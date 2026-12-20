//! Genesis loading, state root and genesis header (geth `toBlockWithRoot`).

use std::{collections::BTreeMap, str::FromStr};

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rlp::Encodable;
use alloy_trie::{root::storage_root_unhashed, EMPTY_ROOT_HASH};
use serde::Deserialize;
use xone_primitives::{BlockNonce, Header, WideBalance};

use crate::{ChainSpec, Error};

/// geth `params.GenesisGasLimit`, used when the genesis gas limit is 0.
const GENESIS_GAS_LIMIT: u64 = 4_712_388;
/// geth `params.InitialBaseFee`.
const INITIAL_BASE_FEE: u64 = 1_000_000_000;
/// keccak256(rlp([])): the uncle hash of a block without uncles.
const EMPTY_UNCLE_HASH: B256 =
    alloy_primitives::b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");
/// geth `types.EmptyBlockAccessListHash`: keccak256(rlp([])), the same value as the empty uncle hash.
const EMPTY_BAL_HASH: B256 = EMPTY_UNCLE_HASH;
/// geth `types.EmptyRequestsHash`: sha256("") (EIP-7685, empty requests list).
const EMPTY_REQUESTS_HASH: B256 =
    alloy_primitives::b256!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

#[derive(Debug, Clone, PartialEq)]
pub struct Genesis {
    pub nonce: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub gas_limit: u64,
    pub difficulty: U256,
    pub mix_hash: B256,
    pub coinbase: Address,
    pub number: u64,
    pub gas_used: u64,
    pub parent_hash: B256,
    pub base_fee: Option<U256>,
    /// EIP-7843 `slotNumber` of an Amsterdam genesis; absent means 0.
    pub slot_number: Option<u64>,
    /// EIP-4844 `excessBlobGas` and `blobGasUsed` of a Cancun-or-later genesis; absent means 0,
    /// as geth `Genesis.toBlockWithRoot`.
    pub excess_blob_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub alloc: BTreeMap<Address, GenesisAccount>,
    /// Official XDC-Subnet `nextValidators` (puppeth writes the initial masternodes here).
    /// The genesis header itself leaves the list empty, as official `ToBlock` does.
    pub next_validators: Vec<Address>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GenesisAccount {
    pub nonce: u64,
    pub balance: WideBalance,
    pub code: Bytes,
    pub storage: BTreeMap<B256, B256>,
}

// Raw JSON shapes. Quantities and addresses are strings so that hex (`0x`),
// decimal and the XDC `xdc` address prefix are all accepted.
fn zero_qty() -> String {
    "0x0".into()
}

fn zero_hash() -> B256 {
    B256::ZERO
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGenesis {
    nonce: String,
    timestamp: String,
    extra_data: Bytes,
    gas_limit: String,
    difficulty: String,
    #[serde(alias = "mixhash", default = "zero_hash")]
    mix_hash: B256,
    coinbase: String,
    #[serde(default)]
    alloc: BTreeMap<String, RawAccount>,
    #[serde(default = "zero_qty")]
    number: String,
    #[serde(default = "zero_qty")]
    gas_used: String,
    #[serde(default = "zero_hash")]
    parent_hash: B256,
    base_fee_per_gas: Option<String>,
    slot_number: Option<String>,
    excess_blob_gas: Option<String>,
    blob_gas_used: Option<String>,
    #[serde(default)]
    next_validators: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawAccount {
    #[serde(default)]
    balance: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code: Option<Bytes>,
    #[serde(default)]
    storage: BTreeMap<String, String>,
}

/// A genesis storage key or value: hex of up to 32 bytes, left-padded, as geth's `storageJSON`.
/// An odd digit count is padded by one nibble.
fn storage_word(s: &str) -> Result<B256, Error> {
    let bad = || Error::InvalidValue {
        field: "alloc storage",
        value: s.to_owned(),
    };
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.len() > 64 {
        return Err(bad());
    }
    let padded = format!("{hex:0>64}");
    B256::from_str(&padded).map_err(|_| bad())
}

fn storage_of(raw: BTreeMap<String, String>) -> Result<BTreeMap<B256, B256>, Error> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let key = storage_word(&k)?;
        if out.insert(key, storage_word(&v)?).is_some() {
            return Err(Error::InvalidValue {
                field: "alloc storage",
                value: format!("{k} names a slot given twice"),
            });
        }
    }
    Ok(out)
}

fn leaf_rlp(nonce: u64, balance: &WideBalance, storage_root: B256, code_hash: B256) -> Vec<u8> {
    let mut p = Vec::new();
    nonce.encode(&mut p);
    balance.encode(&mut p);
    storage_root.encode(&mut p);
    code_hash.encode(&mut p);
    let mut out = Vec::with_capacity(p.len() + 4);
    alloy_rlp::Header {
        list: true,
        payload_length: p.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&p);
    out
}

fn quantity_wide(field: &'static str, s: &str) -> Result<WideBalance, Error> {
    if let Ok(v) = U256::from_str(s) {
        return Ok(WideBalance::from(v));
    }
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| Error::InvalidValue {
            field,
            value: s.to_owned(),
        })?;
    let bytes = alloy_primitives::hex::decode(hex).map_err(|_| Error::InvalidValue {
        field,
        value: s.to_owned(),
    })?;
    let w = WideBalance::from_be_bytes(&bytes);
    w.check_legal().map_err(|_| Error::InvalidValue {
        field,
        value: s.to_owned(),
    })?;
    Ok(w)
}

fn quantity(field: &'static str, s: &str) -> Result<U256, Error> {
    U256::from_str(s).map_err(|_| Error::InvalidValue {
        field,
        value: s.to_owned(),
    })
}

fn quantity_u64(field: &'static str, s: &str) -> Result<u64, Error> {
    u64::try_from(quantity(field, s)?).map_err(|_| Error::InvalidValue {
        field,
        value: s.to_owned(),
    })
}

/// `0x…`, `xdc…` or bare 40 hex digits.
fn address(s: &str) -> Result<Address, Error> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("xdc"))
        .unwrap_or(s);
    Address::from_str(hex).map_err(|_| Error::InvalidValue {
        field: "address",
        value: s.to_owned(),
    })
}

/// The top-level keys of a genesis file, as geth names them.
pub(crate) const GENESIS_KEYS: &[&str] = &[
    "config",
    "nonce",
    "timestamp",
    "extraData",
    "gasLimit",
    "difficulty",
    "mixHash",
    "coinbase",
    "alloc",
    "number",
    "gasUsed",
    "parentHash",
    "baseFeePerGas",
    "slotNumber",
    "excessBlobGas",
    "blobGasUsed",
    "nextValidators",
    "validators",
];

const ACCOUNT_KEYS: &[&str] = &["balance", "nonce", "code", "storage"];

/// Go's `encoding/json` gives an object key to the field of the same name, else to a field whose
/// name differs only in case. Rename each such key of `obj` to the name in `fields`. A key
/// that exactly names a field wins; two keys that differ only in case and name the same field are an
/// error, so no value is dropped without notice.
pub(crate) fn fold_keys(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    fields: &[&str],
) -> Result<(), Error> {
    let keys: Vec<String> = obj.keys().cloned().collect();
    for key in keys {
        if fields.contains(&key.as_str()) {
            continue;
        }
        let Some(name) = fields.iter().find(|f| f.eq_ignore_ascii_case(&key)) else {
            continue;
        };
        if obj.contains_key(*name) {
            return Err(Error::InvalidValue {
                field: "genesis key",
                value: format!("`{key}` and `{name}` differ only in case"),
            });
        }
        if let Some(v) = obj.remove(&key) {
            obj.insert((*name).to_owned(), v);
        }
    }
    Ok(())
}

impl Genesis {
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let mut v: serde_json::Value = serde_json::from_str(json)?;
        if let Some(top) = v.as_object_mut() {
            fold_keys(top, GENESIS_KEYS)?;
            if let Some(alloc) = top.get_mut("alloc").and_then(|a| a.as_object_mut()) {
                for acc in alloc.values_mut().filter_map(|a| a.as_object_mut()) {
                    fold_keys(acc, ACCOUNT_KEYS)?;
                }
            }
        }
        let raw: RawGenesis = serde_json::from_value(v)?;
        let mut alloc = BTreeMap::new();
        for (addr, a) in raw.alloc {
            let account = GenesisAccount {
                nonce: a
                    .nonce
                    .as_deref()
                    .map_or(Ok(0), |n| quantity_u64("nonce", n))?,
                balance: a
                    .balance
                    .as_deref()
                    .map_or(Ok(WideBalance::default()), |b| quantity_wide("balance", b))?,
                // absent `code` in genesis JSON means empty code, as geth
                #[allow(clippy::disallowed_methods)]
                code: a.code.unwrap_or_default(),
                storage: storage_of(a.storage)?,
            };
            // Two spellings of one address (`0x`, `xdc`, bare, hex case) are refused: the key
            // order here is not file order, so no rule could match geth's last-in-file pick.
            if alloc.insert(address(&addr)?, account).is_some() {
                return Err(Error::InvalidValue {
                    field: "alloc",
                    value: format!("{addr} names an address given twice"),
                });
            }
        }
        Ok(Self {
            nonce: quantity_u64("nonce", &raw.nonce)?,
            timestamp: quantity_u64("timestamp", &raw.timestamp)?,
            extra_data: raw.extra_data,
            gas_limit: quantity_u64("gasLimit", &raw.gas_limit)?,
            difficulty: quantity("difficulty", &raw.difficulty)?,
            mix_hash: raw.mix_hash,
            coinbase: address(&raw.coinbase)?,
            number: quantity_u64("number", &raw.number)?,
            gas_used: quantity_u64("gasUsed", &raw.gas_used)?,
            parent_hash: raw.parent_hash,
            base_fee: raw
                .base_fee_per_gas
                .as_deref()
                .map(|b| quantity("baseFeePerGas", b))
                .transpose()?,
            slot_number: raw
                .slot_number
                .as_deref()
                .map(|b| quantity_u64("slotNumber", b))
                .transpose()?,
            excess_blob_gas: raw
                .excess_blob_gas
                .as_deref()
                .map(|b| quantity_u64("excessBlobGas", b))
                .transpose()?,
            blob_gas_used: raw
                .blob_gas_used
                .as_deref()
                .map(|b| quantity_u64("blobGasUsed", b))
                .transpose()?,
            alloc,
            next_validators: raw
                .next_validators
                .into_iter()
                .flatten()
                .map(|a| address(&a))
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    /// Secure-MPT root over the alloc. Empty accounts are kept, as geth does
    /// for genesis.
    pub fn state_root(&self) -> B256 {
        use alloy_trie::{HashBuilder, Nibbles};
        let mut leaves = BTreeMap::new();
        for (addr, a) in &self.alloc {
            let storage = a
                .storage
                .iter()
                .map(|(k, v)| (*k, U256::from_be_bytes(v.0)))
                .filter(|(_, v)| !v.is_zero());
            let storage_root = if a.storage.is_empty() {
                EMPTY_ROOT_HASH
            } else {
                storage_root_unhashed(storage)
            };
            let code_hash = if a.code.is_empty() {
                KECCAK256_EMPTY
            } else {
                keccak256(&a.code)
            };
            leaves.insert(
                keccak256(addr),
                leaf_rlp(a.nonce, &a.balance, storage_root, code_hash),
            );
        }
        if leaves.is_empty() {
            return EMPTY_ROOT_HASH;
        }
        let mut hb = HashBuilder::default();
        for (k, v) in leaves {
            hb.add_leaf(Nibbles::unpack(k), &v);
        }
        hb.root()
    }

    /// Genesis header for `spec`, following geth `toBlockWithRoot`.
    pub fn to_header(&self, spec: &ChainSpec) -> Result<Header, Error> {
        // Amsterdam adds slot number and the block-access-list hash, which
        // genesis still refuses rather than emit a wrong hash. Prague
        // (requestsHash) is implemented under ethereum_rules, matching geth
        // `toBlockWithRoot`. An XDC genesis with a Prague block row is still
        // refused: official XDC hashes must not change.
        if spec.is_prague_at(self.number, self.timestamp) && !spec.ethereum_rules {
            return Err(Error::Unsupported("prague"));
        }
        // Amsterdam under Ethereum rules: geth `toBlockWithRoot` sets the slot number (the genesis
        // value, else 0) and the hash of the empty block access list. An XDC genesis stays refused.
        let amsterdam = spec.is_amsterdam_at(self.number, self.timestamp);
        if amsterdam && !spec.ethereum_rules {
            return Err(Error::Unsupported("amsterdam"));
        }
        // XDC gates the genesis base fee on the EIP-1559 block, not London.
        // Public Ethereum uses London (and the eip1559 row we alias to it).
        let post_1559 = if spec.ethereum_rules {
            spec.london.is_active(self.number) || spec.is_eip1559(self.number)
        } else {
            spec.eip1559.is_active(self.number)
        };
        let base_fee = if post_1559 {
            Some(self.base_fee.unwrap_or(U256::from(INITIAL_BASE_FEE)))
        } else {
            self.base_fee
        };
        Ok(Header {
            parent_hash: self.parent_hash,
            uncle_hash: EMPTY_UNCLE_HASH,
            coinbase: self.coinbase,
            state_root: self.state_root(),
            tx_root: EMPTY_ROOT_HASH,
            receipt_root: EMPTY_ROOT_HASH,
            difficulty: self.difficulty,
            number: self.number,
            gas_limit: if self.gas_limit == 0 {
                GENESIS_GAS_LIMIT
            } else {
                self.gas_limit
            },
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: self.extra_data.clone(),
            mix_digest: self.mix_hash,
            nonce: BlockNonce::from_u64(self.nonce),
            base_fee: if spec.xdpos.subnet { None } else { base_fee },
            // Ethereum-rules genesis (short extraData, or Clique+TTD Engine API
            // genesis) must hash as a public Ethereum header.
            // A subnet genesis always uses the official XDC-Subnet layout.
            layout: if spec.xdpos.subnet {
                xone_primitives::HeaderLayout::XdcSubnet
            } else if spec.ethereum_rules || self.extra_data.len() < 32 + 65 {
                xone_primitives::HeaderLayout::Ethereum
            } else {
                xone_primitives::HeaderLayout::Xdc
            },
            // geth `toBlockWithRoot`: Shanghai genesis includes the empty withdrawals root.
            // Only under ethereum_rules, so official XDC genesis hashes stay unchanged.
            withdrawals_hash: if !spec.xdpos.subnet
                && spec.ethereum_rules
                && spec.is_shanghai_at(self.number, self.timestamp)
            {
                Some(EMPTY_ROOT_HASH)
            } else {
                None
            },
            blob_gas_used: if !spec.xdpos.subnet
                && spec.ethereum_rules
                && spec.is_cancun_at(self.number, self.timestamp)
            {
                Some(self.blob_gas_used.unwrap_or(0))
            } else {
                None
            },
            excess_blob_gas: if !spec.xdpos.subnet
                && spec.ethereum_rules
                && spec.is_cancun_at(self.number, self.timestamp)
            {
                Some(self.excess_blob_gas.unwrap_or(0))
            } else {
                None
            },
            parent_beacon_root: if !spec.xdpos.subnet
                && spec.ethereum_rules
                && spec.is_cancun_at(self.number, self.timestamp)
            {
                Some(B256::ZERO)
            } else {
                None
            },
            requests_hash: if !spec.xdpos.subnet
                && spec.ethereum_rules
                && spec.is_prague_at(self.number, self.timestamp)
            {
                Some(EMPTY_REQUESTS_HASH)
            } else {
                None
            },
            slot_number: (!spec.xdpos.subnet && amsterdam).then(|| self.slot_number.unwrap_or(0)),
            block_access_list_hash: (!spec.xdpos.subnet && amsterdam).then_some(EMPTY_BAL_HASH),
            // Official XDC-Subnet ToBlock leaves Validators/NextValidators/Penalties empty
            // on the genesis header; Extra still holds the initial masternodes.
            ..Default::default()
        })
    }

    pub fn hash(&self, spec: &ChainSpec) -> Result<B256, Error> {
        Ok(self.to_header(spec)?.hash())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ForkBlock, Network};
    use alloy_primitives::b256;

    fn hash_of(n: Network) -> B256 {
        n.genesis().unwrap().hash(&n.spec()).unwrap()
    }

    // Constants from geth-XDC params/config.go lines 40-44 at the pinned SHA.
    #[test]
    fn genesis_hash_mainnet() {
        assert_eq!(
            hash_of(Network::Mainnet),
            b256!("4a9d748bd78a8d0385b67788c2435dcdb914f98a96250b68863a1f8b7642d6b1")
        );
    }

    #[test]
    fn genesis_hash_apothem() {
        assert_eq!(
            hash_of(Network::Apothem),
            b256!("bdea512b4f12ff1135ec92c00dc047ffb93890c2ea1aa0eefe9b013d80640075")
        );
    }

    #[test]
    fn genesis_hash_devnet() {
        assert_eq!(
            hash_of(Network::Devnet),
            b256!("b8be003946a9c2688e9f1e255a5567c3d144293ccde2ffb38452a5840081b402")
        );
    }

    #[test]
    fn genesis_hash_devnet551() {
        assert_eq!(
            hash_of(Network::Devnet551),
            b256!("50e63112ebf55bba9115ea875eedc3f6c62b42440d23786323e2678a9848b7ac")
        );
    }

    // Block 0 of the net2040 archive (`eth_getBlockByNumber(0)`, geth-XDC net2040-geth-archive-de6c).
    #[test]
    fn genesis_hash_net2040() {
        assert_eq!(
            hash_of(Network::Net2040),
            b256!("8d8ff2e9d8369b7b4af5a84eb010e2b1a358eefa9f971985435d538dda235714")
        );
    }

    // Block 0 of the canonical QNet 5051 reset genesis (epoch 900, WP v0.5 ladder); the fork table
    // carries the same hash. With `pq-devnet` the PQ rows and the v0.5 stage rows come from the genesis file.
    #[test]
    fn genesis_hash_qnet() {
        let want = b256!("71de95836cf737a797ee11a96001a81140b74b4956ea12ce563c10505117fe8a");
        assert_eq!(hash_of(Network::Qnet), want);
        let spec = Network::Qnet.spec();
        assert_eq!((spec.chain_id, spec.genesis_hash), (5051, want));
        assert_eq!(
            spec.genesis_state_root,
            b256!("442756f8f00c785a1f7ab94f6ddc537e9c1d0d8a7cebd26d77a2c18ae9a7a43e")
        );
        let pq = cfg!(feature = "pq-devnet");
        assert_eq!(spec.pq_block == crate::ForkBlock::At(5400), pq);
        assert_eq!(spec.pq_consensus_block == crate::ForkBlock::At(6300), pq);
        assert_eq!(spec.pq_verify_block == crate::ForkBlock::At(5400), pq);
        assert_eq!(spec.pq_v05_stage1_block == crate::ForkBlock::At(5400), pq);
        assert_eq!(spec.pq_v05_stage2_block == crate::ForkBlock::At(6300), pq);
        assert_eq!(spec.pq_v05_stage3_block == crate::ForkBlock::At(7200), pq);
        assert_eq!(spec.pq_v05_stage4_block == crate::ForkBlock::At(8100), pq);
        assert_eq!(spec.time_fork("bogota"), pq.then_some(1_765_148_583));
        assert_eq!(spec.frame_fee_burn, pq);
    }

    #[test]
    fn base_fee_follows_eip1559_block_not_london() {
        // Devnet has London at 0 but EIP-1559 at 25000: no base fee at genesis.
        let spec = Network::Devnet.spec();
        assert!(spec.london.is_active(0));
        let g = Network::Devnet.genesis().unwrap();
        assert_eq!(g.to_header(&spec).unwrap().base_fee, None);

        let mut early = spec;
        early.eip1559 = ForkBlock::At(0);
        let h = g.to_header(&early).unwrap();
        assert_eq!(h.base_fee, Some(U256::from(INITIAL_BASE_FEE)));
        assert_ne!(h.hash(), hash_of(Network::Devnet));
    }

    #[test]
    fn unsupported_genesis_forks_are_refused() {
        let g = Network::Mainnet.genesis().unwrap();
        let mut spec = Network::Mainnet.spec();
        spec.prague = ForkBlock::At(0);
        assert!(matches!(
            g.to_header(&spec),
            Err(Error::Unsupported("prague"))
        ));
    }

    /// Hive Amsterdam fixtures start at genesis: the header carries the slot number (genesis value or 0)
    /// and the empty access-list hash, as geth `toBlockWithRoot` makes it. An XDC spec still refuses.
    #[test]
    fn an_amsterdam_genesis_under_ethereum_rules_has_slot_and_empty_bal_hash() {
        let json = include_str!("../../../conformance/hive/xoners/testdata/devp2p-genesis.json");
        let mut file: serde_json::Value = serde_json::from_str(json).unwrap();
        for k in [
            "cancunTime",
            "pragueTime",
            "osakaTime",
            "bpo1Time",
            "bpo2Time",
            "amsterdamTime",
        ] {
            file["config"][k] = 0.into();
        }
        let spec = crate::ChainSpec::from_genesis_json(&file.to_string()).expect("amsterdam at 0");
        let g = Genesis::from_json(&file.to_string()).unwrap();
        let h = g.to_header(&spec).unwrap();
        assert_eq!(h.slot_number, Some(0));
        assert_eq!(h.block_access_list_hash, Some(EMPTY_BAL_HASH));
        assert_eq!(h.hash(), spec.genesis_hash);
        file["slotNumber"] = "0x7".into();
        let g7 = Genesis::from_json(&file.to_string()).unwrap();
        let h7 = g7.to_header(&spec).unwrap();
        assert_eq!(h7.slot_number, Some(7));
        assert_ne!(h7.hash(), h.hash());
        // excessBlobGas and blobGasUsed are taken from the file (geth toBlockWithRoot)
        assert_eq!((h.excess_blob_gas, h.blob_gas_used), (Some(0), Some(0)));
        file["excessBlobGas"] = "0x2a0000".into();
        file["blobGasUsed"] = "0x20000".into();
        let hb = Genesis::from_json(&file.to_string())
            .unwrap()
            .to_header(&spec)
            .unwrap();
        assert_eq!(
            (hb.excess_blob_gas, hb.blob_gas_used),
            (Some(0x2a0000), Some(0x20000))
        );
        assert_ne!(hb.hash(), h7.hash());
        // not Amsterdam at genesis: neither field
        let early = Network::Mainnet.genesis().unwrap();
        let h = early.to_header(&Network::Mainnet.spec()).unwrap();
        assert!(h.slot_number.is_none() && h.block_access_list_hash.is_none());
        // an XDC rules spec with Amsterdam at 0 is refused as before
        let mut xdc = Network::Mainnet.spec();
        xdc.amsterdam = ForkBlock::At(0);
        assert!(matches!(
            early.to_header(&xdc),
            Err(Error::Unsupported("amsterdam"))
        ));
    }

    #[test]
    fn address_prefixes_and_quantities() {
        let a = "00000000000000000000000000000000000000ab";
        let want = Address::from_str(a).unwrap();
        assert_eq!(address(a).unwrap(), want);
        assert_eq!(address(&format!("0x{a}")).unwrap(), want);
        assert_eq!(address(&format!("xdc{a}")).unwrap(), want);
        assert!(address("xdc12").is_err());
        assert_eq!(quantity_u64("n", "0x10").unwrap(), 16);
        assert_eq!(quantity_u64("n", "16").unwrap(), 16);
        assert!(quantity_u64("n", "0xzz").is_err());
    }

    #[test]
    fn hive_devp2p_genesis_hash_matches_chain_rlp_parent() {
        let json = include_str!("../../../conformance/hive/xoners/testdata/devp2p-genesis.json");
        let spec = crate::ChainSpec::from_genesis_json(json).expect("mapped hive genesis");
        assert!(spec.ethereum_rules);
        assert_eq!(
            spec.genesis_hash,
            b256!("1518c33dab6ed4dbb2d0c48239ac2f00acc0e28dc43660bb745a0f127552024c")
        );
        assert_eq!(spec.fork_schedule.time_forks[0], 60);
        // Hive mapper may also copy public-Ethereum-only *Block keys used for ForkID.
        let mut file: serde_json::Value = serde_json::from_str(json).unwrap();
        file["config"]["arrowGlacierBlock"] = 0.into();
        file["config"]["daoForkBlock"] = 0.into();
        let with = crate::ChainSpec::from_genesis_json(&file.to_string())
            .expect("ethereum-only *Block keys are ignored on a short extraData genesis");
        assert_eq!(with.genesis_hash, spec.genesis_hash);
        assert_eq!(with.fork_schedule, spec.fork_schedule);
    }
}
