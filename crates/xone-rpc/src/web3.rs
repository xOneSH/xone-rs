//! `web3_*`. `web3_clientVersion` is the build's one stamp. `web3_sha3` returns the
//! Keccak-256 digest of one hexadecimal byte string (#1214).

use crate::{
    json,
    server::{Cost, Registry},
    types::{Params, R},
};
use alloy_primitives::keccak256;
use serde_json::Value;

pub fn register(r: &mut Registry) {
    r.add("web3_clientVersion", Cost::C0, |c, _| {
        Ok(Value::String(c.be.net.client_version()))
    });
    r.add("web3_sha3", Cost::C0, sha3);
}

fn sha3(_: &crate::server::Ctx, p: &Params) -> R {
    Ok(json::hex(keccak256(p.bytes(0)?).as_slice()))
}
