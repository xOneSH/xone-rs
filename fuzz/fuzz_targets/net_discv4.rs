//! discv4 datagrams (`xone-net` `discv4.rs`): raw bytes, and a correctly hashed and signed packet
//! built around the fuzz input (the first byte is the packet type, the rest the RLP body), so the
//! body decoders for every packet type are reached and not only the hash check. Nothing may panic;
//! an accepted packet re-encodes and decodes to the same packet.
#![no_main]
use alloy_primitives::keccak256;
use libfuzzer_sys::fuzz_target;
use secp256k1::{ecdsa::RecoverableSignature, Message, SecretKey};
use xone_net::discv4;

fuzz_target!(|data: &[u8]| {
    let _ = discv4::decode(data);
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    let mut typed = vec![*kind];
    typed.extend_from_slice(body);
    let Ok(key) = SecretKey::from_secret_bytes([7u8; 32]) else {
        return;
    };
    let digest = Message::from_digest(keccak256(&typed).0);
    let (rid, sig) = RecoverableSignature::sign_ecdsa_recoverable(digest, &key).serialize_compact();
    let mut out = vec![0u8; 32];
    out.extend_from_slice(&sig);
    out.push(u8::from(rid));
    out.extend_from_slice(&typed);
    let hash = keccak256(&out[32..]);
    out[..32].copy_from_slice(hash.as_slice());
    if let Ok((packet, from, _)) = discv4::decode(&out) {
        let (again, _) = discv4::encode(&key, &packet);
        if let Ok((p2, from2, _)) = discv4::decode(&again) {
            assert_eq!(from, from2);
            assert_eq!(packet, p2);
        }
    }
});
