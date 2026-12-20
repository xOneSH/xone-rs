//! Post-quantum signature profile, as library code. Nothing in a default or release build
//! reaches this crate: a shipping crate may depend on it only through the default-off
//! `pq-profiles-lab` feature, and that feature is never on together with `pq-devnet`.
//!
//! This crate is a lab surface. It selects no profile, activates nothing and is read by no
//! consensus path. It holds the typed message and the leaf rule ([`msg`]), the pair verify code
//! ([`pair`]), the key proof of possession ([`pop`]), the signing keys ([`keys`]) and the durable leaf log ([`leaflog`]).

pub mod interchange;
pub mod keys;
pub mod leaflog;
pub mod msg;
pub mod pair;
pub mod pop;

/// Public key and signature bytes of the 144-bit leanXMSS profile, read from the library the
/// pinned revision builds. They are not typed here.
pub const LEAN_XMSS_SIZES: (usize, usize) = (lean_xmss::PUB_KEY_SIZE, lean_xmss::SIG_SIZE);

/// Public key and signature bytes of the 160-bit leanXMSS profile (leanEthereum/leanVM#1182 at 54f18e6c).
pub const LEAN_XMSS_160_SIZES: (usize, usize) =
    (lean_xmss_160::PUB_KEY_SIZE, lean_xmss_160::SIG_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    /// The pin is the 144-bit profile (36-byte key, 1,894-byte signature), not the 32-byte key and
    /// 2,404-byte signature of the older leanXMSS profile.
    #[test]
    fn pinned_library_is_the_144_bit_profile() {
        assert_eq!(LEAN_XMSS_SIZES, (36, 1_894));
    }

    /// The 160-bit pin: 40-byte key (20-byte root and public parameter), 2,264-byte signature (4-byte leaf
    /// index, 20-byte randomizer, 80 chains and 32 path nodes of 20 bytes), 40-byte message.
    #[test]
    fn pinned_160_library_is_the_160_bit_profile() {
        assert_eq!(LEAN_XMSS_160_SIZES, (40, 2_264));
        assert_eq!(lean_xmss_160::MESSAGE_LEN, 40);
        assert_eq!(lean_xmss_160::LOG_LIFETIME, 32);
    }
}
