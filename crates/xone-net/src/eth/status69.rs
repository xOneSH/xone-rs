//! eth/69–72 `StatusPacket` (geth `eth/protocols/eth/protocol.go`).
//! Fields: version, network id, 32-byte genesis, ForkID, earliest, latest, latest hash.
//! There is no TD; sending the eth/100 five-field packet makes Hive fail with
//! "input string too short for common.Hash, decoding into (*eth.StatusPacket).Genesis".

use alloy_primitives::B256;
use alloy_rlp::{RlpDecodable, RlpEncodable};

use crate::eth::status62::StatusError;

/// EIP-2124 identifier as geth encodes it: `[hash:4, next]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, RlpEncodable, RlpDecodable)]
pub struct ForkId {
    pub hash: [u8; 4],
    pub next: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Status69 {
    pub version: u32,
    pub network_id: u64,
    pub genesis: B256,
    pub fork_id: ForkId,
    pub earliest: u64,
    pub latest: u64,
    pub latest_hash: B256,
}

fn check(
    got_net: u64,
    got_ver: u32,
    got_genesis: B256,
    network_id: u64,
    genesis: B256,
    version: u64,
) -> Result<(), StatusError> {
    if got_net != network_id {
        return Err(StatusError::NetworkId {
            got: got_net,
            want: network_id,
        });
    }
    if u64::from(got_ver) != version {
        return Err(StatusError::Version {
            got: got_ver,
            want: version,
        });
    }
    if got_genesis != genesis {
        return Err(StatusError::Genesis {
            got: got_genesis,
            want: genesis,
        });
    }
    Ok(())
}

impl Status69 {
    pub fn validate(
        &self,
        network_id: u64,
        genesis: B256,
        version: u64,
    ) -> Result<(), StatusError> {
        check(
            self.network_id,
            self.version,
            self.genesis,
            network_id,
            genesis,
            version,
        )?;
        // the same rule as BlockRangeUpdate (#1626)
        if self.earliest > self.latest {
            return Err(StatusError::BlockRange {
                earliest: self.earliest,
                latest: self.latest,
            });
        }
        if !crate::eth::range_ok(self.earliest, self.latest, self.latest_hash) {
            return Err(StatusError::LatestHash);
        }
        Ok(())
    }
}

/// eth/69 `BlockRangeUpdate` (0x11): `[earliest, latest, latestHash]`, no request id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BlockRange {
    pub earliest: u64,
    pub latest: u64,
    pub latest_hash: B256,
}

/// Public Ethereum eth/66-68 `StatusPacket68`: six fields with ForkID. XDC networks keep the
/// five-field [`crate::eth::status62::Status62`]; this type is only for the Ethereum profile.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Status68 {
    pub version: u32,
    pub network_id: u64,
    pub td: alloy_primitives::U256,
    pub head: B256,
    pub genesis: B256,
    pub fork_id: ForkId,
}

impl Status68 {
    /// Network, version, genesis, in geth's order. The caller then applies the ForkID filter.
    pub fn validate(
        &self,
        network_id: u64,
        genesis: B256,
        version: u64,
    ) -> Result<(), StatusError> {
        check(
            self.network_id,
            self.version,
            self.genesis,
            network_id,
            genesis,
            version,
        )
    }
}

/// Public Ethereum eth/66-68 (Status with ForkID but with TD, not a block range).
pub fn uses_status68(version: u64) -> bool {
    (66..69).contains(&version)
}

/// Public Ethereum eth/69 and later use this Status layout (Hive testers speak 69–72).
pub fn uses_status69(version: u64) -> bool {
    (69..100).contains(&version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;
    use alloy_rlp::Decodable;

    /// #1626: a Status with earliest > latest or a zero latest hash is refused.
    #[test]
    fn status69_refuses_an_empty_range_and_a_zero_latest_hash() {
        let g = B256::repeat_byte(1);
        let ok = Status69 {
            version: 69,
            network_id: 1,
            genesis: g,
            fork_id: ForkId::default(),
            earliest: 0,
            latest: 5,
            latest_hash: B256::repeat_byte(2),
        };
        assert_eq!(ok.validate(1, g, 69), Ok(()));
        let mut bad = ok.clone();
        bad.earliest = 10;
        assert_eq!(
            bad.validate(1, g, 69),
            Err(StatusError::BlockRange {
                earliest: 10,
                latest: 5
            })
        );
        let mut zero = ok.clone();
        zero.latest_hash = B256::ZERO;
        assert_eq!(zero.validate(1, g, 69), Err(StatusError::LatestHash));
        let mut genesis_only = ok;
        genesis_only.latest = 0;
        assert_eq!(genesis_only.validate(1, g, 69), Ok(()));
    }

    #[test]
    fn status69_round_trips_and_is_seven_fields() {
        let s = Status69 {
            version: 72,
            network_id: 1,
            genesis: b256!("1518c33dab6ed4dbb2d0c48239ac2f00acc0e28dc43660bb745a0f127552024c"),
            fork_id: ForkId {
                hash: [0x11, 0x22, 0x33, 0x44],
                next: 60,
            },
            earliest: 0,
            latest: 60,
            latest_hash: B256::repeat_byte(7),
        };
        let enc = alloy_rlp::encode(&s);
        let back = Status69::decode(&mut &enc[..]).unwrap();
        assert_eq!(back, s);
        // first field after the list header is version=72 (0x48), not a short integer TD
        assert!(enc.len() > 40, "{}", enc.len());
    }

    /// The eth/68 Status layout of devp2p `caps/eth.md`, with the values of reth's status vector
    /// (td 36206751599115524359527, mainnet genesis, ForkID b715077d/0). Bytes hand-built from the spec.
    #[test]
    fn status68_matches_the_spec_encoding() {
        let s = Status68 {
            version: 68,
            network_id: 1,
            td: "36206751599115524359527".parse().unwrap(),
            head: b256!("feb27336ca7923f8fab3bd617fcb6e75841538f71c1bcfc267d7838489d9e13d"),
            genesis: b256!("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"),
            fork_id: ForkId {
                hash: [0xb7, 0x15, 0x07, 0x7d],
                next: 0,
            },
        };
        let want = "f85644018a07aac59dabcdd74bc567a0feb27336ca7923f8fab3bd617fcb6e75841538f71c1bcfc267d7838489d9e13da0d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3c684b715077d80";
        let enc = alloy_rlp::encode(&s);
        assert_eq!(hex_of(&enc), want);
        assert_eq!(Status68::decode(&mut &enc[..]).unwrap(), s);
        assert!(s.validate(1, s.genesis, 68).is_ok());
        assert!(matches!(
            s.validate(2, s.genesis, 68),
            Err(StatusError::NetworkId { .. })
        ));
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
