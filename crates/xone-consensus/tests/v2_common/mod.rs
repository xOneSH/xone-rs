use alloy_primitives::{B256, U256};
use xone_state::testkit::MemState;

/// 0x88 storage as the vector wrote it; every address reads it.
pub fn words_of(w: &[(B256, B256)]) -> MemState {
    MemState::words(w.iter().map(|(k, v)| (*k, U256::from_be_bytes(v.0))))
}
