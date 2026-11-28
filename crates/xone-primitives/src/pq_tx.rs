//! #1959 groundwork: the reserved PQ transaction type and its size and gas arithmetic. Nothing here
//! is decoded, admitted or executed: the transaction decoder refuses this type byte exactly as it
//! refuses every unassigned type, and no envelope that exists today changes
//! (`docs/pq/pq-tx-type.md`).

use crate::crypto_hybrid::{hybrid_signature_len, pq_sizes};

/// The EIP-2718 type byte reserved for a PQ-authenticated transaction. Not `0x00..=0x04` (legacy
/// to EIP-7702) and not `0x05` (the EIP-7702 authorization magic). Provisional: the number is
/// assigned by the activation fork (#1961), and until then the decoder refuses it.
pub const PQ_TX_TYPE: u8 = 0x50;

/// RLP overhead of the public key field when it is carried (first use): a string longer than 55
/// bytes has a 1-byte prefix plus a length of up to 2 bytes for every reserved key size.
const PUBKEY_RLP: usize = 3;

/// Gas per non-zero calldata byte (EIP-2028), the upper bound for signature and key bytes.
pub const GAS_PER_AUTH_BYTE: u64 = 16;

/// Bytes a PQ transaction carries for its authority, instead of today's `y r s` (about 67 B):
/// the hybrid signature (secp256k1 AND the PQ scheme `id`), plus the PQ public key on the first
/// transaction of the account (`first_use`), after which it is registered state. `None` for an id
/// that is not a reserved signature scheme.
pub fn auth_bytes(id: u16, first_use: bool) -> Option<usize> {
    let sig = hybrid_signature_len(id)?;
    let key = if first_use {
        pq_sizes(id)?.public_key + PUBKEY_RLP
    } else {
        0
    };
    Some(sig + key)
}

/// Upper bound of the calldata-style gas for [`auth_bytes`]: every byte priced as non-zero. The
/// verification gas is separate and comes from the cost lab (#1962); it is not chosen here.
pub fn auth_byte_gas(id: u16, first_use: bool) -> Option<u64> {
    auth_bytes(id, first_use)
        .and_then(|b| u64::try_from(b).ok())
        .map(|b| b * GAS_PER_AUTH_BYTE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_type_avoids_every_assigned_byte() {
        // 0..=4 are tx types, 0x05 is the EIP-7702 authorization magic, EIP-2718 types are < 0x7f
        let assigned = [0x00_u8, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert!(!assigned.contains(&PQ_TX_TYPE));
        assert!((0x06..0x7f).contains(&PQ_TX_TYPE));
    }

    /// The arithmetic in `docs/pq/pq-tx-type.md`.
    #[test]
    fn auth_bytes_and_gas_per_scheme() {
        assert_eq!(auth_bytes(0x0002, false), Some(3_385));
        assert_eq!(auth_bytes(0x0002, true), Some(5_340));
        assert_eq!(auth_bytes(0x0003, false), Some(4_703));
        assert_eq!(auth_bytes(0x0003, true), Some(7_298));
        assert_eq!(auth_bytes(0x0004, false), Some(7_932));
        assert_eq!(auth_bytes(0x0004, true), Some(7_967));
        assert_eq!(auth_byte_gas(0x0002, false), Some(54_160));
        assert_eq!(auth_byte_gas(0x0002, true), Some(85_440));
        assert_eq!(auth_byte_gas(0x0004, true), Some(127_472));
        // ML-KEM-768 is key establishment, never a transaction signature; secp256k1 is today's path
        assert_eq!(auth_bytes(0x0005, true), None);
        assert_eq!(auth_bytes(0x0001, false), None);
    }
}

#[cfg(test)]
mod activation {
    use crate::crypto_hybrid::never_active;

    /// `docs/pq/apothem-activation.md`: the activation design sets no fork block, so no PQ id is
    /// active in this build on any network, including the reserved and lab ranges.
    #[test]
    fn apothem_activation_sets_no_fork_block() {
        assert!((0..=u16::MAX).all(|id| !never_active(id)));
    }
}
