//! Test fixtures for EIP-8141 PROOF frames at the node's ingress points: a chain spec with
//! Bogota (hegota-devnet-0 frames) on or off, and a PROOF-frame transaction.
#![allow(clippy::unwrap_used)]

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_evm::frame::{Frame, FrameTx, Mode, Profile};

/// Genesis JSON of an Ethereum-rules chain (Cancun), with `bogotaTime` 0 when `bogota`.
pub(super) fn genesis_json(bogota: bool) -> String {
    format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0{}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{}","coinbase":"0x{}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        if bogota { r#","bogotaTime":0"# } else { "" },
        "0".repeat(64),
        "0".repeat(40),
    )
}

/// A type-6 transaction in the EIP-8141 payload: one PROOF frame (key 1, message 0, 8 proof
/// bytes), naming `blob_hashes`.
pub(super) fn proof_tx(blob_hashes: Vec<B256>) -> Bytes {
    let mut data = vec![0u8; 64];
    data[31] = 1;
    data.extend_from_slice(&[7; 8]);
    FrameTx {
        chain_id: 1,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender: Address::repeat_byte(1),
        frames: vec![Frame {
            mode: Mode::Proof,
            flags: 0,
            to: Some(Address::repeat_byte(2)),
            execution_gas: 80_000,
            state_gas: 0,
            value: U256::ZERO,
            data: Bytes::from(data),
        }],
        max_fee: Bytes::from_static(&[10]),
        max_priority_fee: Bytes::new(),
        blob_hashes,
    }
    .encode()
    .into()
}
