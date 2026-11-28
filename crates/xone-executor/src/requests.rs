//! EIP-7685 execution requests of a Prague block, under Ethereum rules only.
//!
//! The list is ordered by request type and skips a type with no data: `0x00` deposits
//! (EIP-6110, parsed from the deposit-contract logs of the block's receipts), `0x01` withdrawals
//! (EIP-7002) and `0x02` consolidations (EIP-7251), the last two being the output of the
//! post-block system calls. Each item is `type || data`.

use alloy_primitives::{b256, Address, Bytes, Log, B256, U256};
use sha2::{Digest, Sha256};

/// `keccak256("DepositEvent(bytes,bytes,bytes,bytes,bytes)")`.
const DEPOSIT_TOPIC: B256 =
    b256!("649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5");

/// ABI size of a `DepositEvent` data: five dynamic `bytes` (48, 32, 8, 96 and 8 bytes).
const DEPOSIT_LOG_LEN: usize = 576;

/// EIP-6110: the packed `pubkey || credentials || amount || signature || index` of every
/// deposit log of `contract`, in log order. `Err` is a log the block must not contain.
pub fn parse_deposits<'a>(
    logs: impl Iterator<Item = &'a Log>,
    contract: Address,
) -> Result<Vec<u8>, String> {
    // (data offset, length) of each field in the ABI encoding
    const FIELDS: [(usize, usize); 5] = [(192, 48), (288, 32), (352, 8), (416, 96), (544, 8)];
    let mut out = Vec::new();
    for log in logs {
        if log.address != contract || log.data.topics().first() != Some(&DEPOSIT_TOPIC) {
            continue;
        }
        let d = &log.data.data;
        if d.len() != DEPOSIT_LOG_LEN {
            return Err(format!(
                "deposit log of {} bytes, want {DEPOSIT_LOG_LEN}",
                d.len()
            ));
        }
        // EELS `extract_deposit_data`: the five head words are fixed ABI offsets.
        for (i, off) in [160usize, 256, 320, 384, 512].into_iter().enumerate() {
            if U256::from_be_slice(&d[32 * i..32 * i + 32]) != U256::from(off) {
                return Err("deposit log with a malformed field offset".into());
            }
        }
        for (off, len) in FIELDS {
            let word = &d[off - 32..off];
            if U256::from_be_slice(word) != U256::from(len) {
                return Err("deposit log with a malformed field length".into());
            }
            out.extend_from_slice(&d[off..off + len]);
        }
    }
    Ok(out)
}

/// The ordered, empty-skipping list: `(type, data)` pairs in type order.
pub fn request_list(parts: impl IntoIterator<Item = (u8, Vec<u8>)>) -> Vec<Bytes> {
    parts
        .into_iter()
        .filter(|(_, data)| !data.is_empty())
        .map(|(ty, data)| {
            let mut v = Vec::with_capacity(1 + data.len());
            v.push(ty);
            v.extend_from_slice(&data);
            v.into()
        })
        .collect()
}

/// EIP-7685: `sha256(sha256(request_0) ++ sha256(request_1) ++ ...)`; `sha256("")` when empty.
pub fn requests_hash(requests: &[Bytes]) -> B256 {
    let mut acc = Sha256::new();
    for r in requests {
        acc.update(Sha256::digest(r));
    }
    B256::from_slice(&acc.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{address, keccak256, LogData};

    const CONTRACT: Address = address!("00000000219ab540356cBB839Cbe05303d7705Fa");

    fn word(n: usize) -> [u8; 32] {
        U256::from(n).to_be_bytes()
    }

    /// An ABI-encoded `DepositEvent` with each field filled with `fill`.
    fn deposit_log(fill: u8) -> Log {
        let lens = [48usize, 32, 8, 96, 8];
        let mut d = Vec::new();
        let mut off = 160;
        for l in lens {
            d.extend_from_slice(&word(off));
            off += 32 + l.div_ceil(32) * 32;
        }
        for l in lens {
            d.extend_from_slice(&word(l));
            let mut f = vec![fill; l];
            f.resize(l.div_ceil(32) * 32, 0);
            d.extend_from_slice(&f);
        }
        assert_eq!(d.len(), DEPOSIT_LOG_LEN);
        Log {
            address: CONTRACT,
            data: LogData::new_unchecked(vec![DEPOSIT_TOPIC], d.into()),
        }
    }

    #[test]
    fn topic_is_the_deposit_event() {
        assert_eq!(
            keccak256("DepositEvent(bytes,bytes,bytes,bytes,bytes)"),
            DEPOSIT_TOPIC
        );
    }

    #[test]
    fn deposit_log_parses_to_192_packed_bytes() {
        let logs = [deposit_log(0xaa), deposit_log(0xbb)];
        let out = parse_deposits(logs.iter(), CONTRACT).unwrap();
        assert_eq!(out.len(), 384);
        assert!(out[..192].iter().all(|b| *b == 0xaa));
        assert!(out[192..].iter().all(|b| *b == 0xbb));
        // another address or topic is not a deposit
        let mut other = deposit_log(1);
        other.address = Address::ZERO;
        assert!(parse_deposits([other].iter(), CONTRACT).unwrap().is_empty());
        // a deposit log of the wrong size is an error
        let mut bad = deposit_log(1);
        bad.data = LogData::new_unchecked(vec![DEPOSIT_TOPIC], vec![0; 575].into());
        assert!(parse_deposits([bad].iter(), CONTRACT).is_err());
    }

    #[test]
    fn a_wrong_offset_word_is_refused() {
        for i in 0..5 {
            for bad in [U256::ZERO, U256::MAX] {
                let mut log = deposit_log(1);
                let mut d = log.data.data.to_vec();
                d[32 * i..32 * i + 32].copy_from_slice(&bad.to_be_bytes::<32>());
                log.data = LogData::new_unchecked(vec![DEPOSIT_TOPIC], d.into());
                assert_eq!(
                    parse_deposits([log].iter(), CONTRACT),
                    Err("deposit log with a malformed field offset".to_string())
                );
            }
        }
    }

    #[test]
    fn list_skips_empty_types_and_prefixes_the_type() {
        let l = request_list([(0, vec![]), (1, vec![7; 76]), (2, vec![])]);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0][0], 1);
        assert_eq!(l[0].len(), 77);
        assert!(request_list([(0, vec![]), (1, vec![])]).is_empty());
    }

    #[test]
    fn hash_is_sha256_of_the_item_hashes() {
        // empty list: sha256("")
        assert_eq!(
            requests_hash(&[]),
            b256!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        let items = request_list([(0, vec![1, 2]), (2, vec![3])]);
        let mut cat = Vec::new();
        cat.extend_from_slice(&Sha256::digest([0u8, 1, 2]));
        cat.extend_from_slice(&Sha256::digest([2u8, 3]));
        assert_eq!(
            requests_hash(&items),
            B256::from_slice(&Sha256::digest(&cat))
        );
    }
}
