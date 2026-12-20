//! Lab-only verify-result cache around two lab precompile rows: EIP-8355 `VERIFY_MLDSA65` (0x13) and
//! BEP-736 `SLHDSASHA2128SVERIFY` (0x102). Nothing here ships and no address in `crates/xone-evm`
//! uses it; `tests/verify_cache.rs` is the check.
//!
//! Rules (each one is pinned by a test):
//! - at most [`MAX_ENTRIES`] entries, cleared by [`VerifyCache::new_block`];
//! - key = SHA-256(input ++ precompile address), address as two big-endian bytes;
//! - the value is the 32-byte output word only;
//! - gas is the row's full gas on a hit as on a miss, so gas never depends on cache state;
//! - when the cache is full nothing is inserted and the result is computed directly, so the result
//!   never depends on cache state.

use super::precompile::{Bep736Pc, MlDsaPc, BEP736_SLHDSA128S, MLDSA65};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Entry limit per block.
pub const MAX_ENTRIES: usize = 8_192;

/// The two cached rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    MlDsa65,
    SlhDsaSha2_128s,
}

impl Row {
    pub fn address(self) -> u16 {
        match self {
            Row::MlDsa65 => MLDSA65.address as u16,
            Row::SlhDsaSha2_128s => BEP736_SLHDSA128S.address,
        }
    }

    /// Full gas of the row for this input length.
    pub fn gas(self, input_len: usize) -> u64 {
        match self {
            Row::MlDsa65 => MlDsaPc::gas(&MLDSA65, input_len),
            Row::SlhDsaSha2_128s => BEP736_SLHDSA128S.gas,
        }
    }

    /// The uncached result.
    pub fn run(self, input: &[u8]) -> [u8; 32] {
        match self {
            Row::MlDsa65 => MlDsaPc::run(&MLDSA65, input),
            Row::SlhDsaSha2_128s => Bep736Pc::run(&BEP736_SLHDSA128S, input),
        }
    }
}

pub fn cache_key(row: Row, input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input);
    h.update(row.address().to_be_bytes());
    h.finalize().into()
}

#[derive(Debug)]
pub struct VerifyCache {
    enabled: bool,
    map: HashMap<[u8; 32], [u8; 32]>,
    hits: u64,
}

impl VerifyCache {
    pub fn new() -> Self {
        Self {
            enabled: true,
            map: HashMap::new(),
            hits: 0,
        }
    }

    /// Cache off: every call computes directly.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::new()
        }
    }

    /// Block boundary: drop every entry.
    pub fn new_block(&mut self) {
        self.map.clear();
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    /// `(gas, output word)`. Gas is always the row's full gas.
    pub fn call(&mut self, row: Row, input: &[u8]) -> (u64, [u8; 32]) {
        let gas = row.gas(input.len());
        // A wrong-length SLH-DSA input is rejected by a length check; do not hash it to find that out.
        let cheap_reject =
            row == Row::SlhDsaSha2_128s && input.len() != BEP736_SLHDSA128S.input_len();
        if !self.enabled || cheap_reject {
            return (gas, row.run(input));
        }
        let key = cache_key(row, input);
        if let Some(word) = self.map.get(&key) {
            self.hits += 1;
            return (gas, *word);
        }
        let word = row.run(input);
        if self.map.len() < MAX_ENTRIES {
            self.map.insert(key, word);
        }
        (gas, word)
    }
}
