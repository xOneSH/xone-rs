//! Account balance as geth-XDC stores it: the true value plus its wrapped low part.
//!
//! geth-XDC keeps `StateAccount.Balance` (uint256, the value mod 2^256) and
//! `BigBalance` (the true integer, set only above 2^256-1). The EVM sees only the
//! wrapped part (`GetBalance`, so BALANCE, SELFBALANCE and SELFDESTRUCT);
//! the trie leaf carries the true integer as an unbounded RLP big integer
//! (core/types/gen_account_rlp.go, state_account.go).

use alloy_primitives::aliases::U320;
use alloy_primitives::U256;
use alloy_rlp::{BufMut, Decodable, Encodable, Error as RlpError, Header};

/// Largest legal balance is 2^MAX_WIDE_BITS - 1. Genesis alone funds at most nine
/// accounts with 2^256-1, so supply is below 2^260; this bound keeps one extra
/// RLP byte of room and is enforced as a typed error, never a wrap.
pub const MAX_WIDE_BITS: u64 = 264;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WideBalanceError {
    #[error("balance would be negative")]
    Underflow,
    #[error("balance above 2^{MAX_WIDE_BITS}-1")]
    AboveBound,
}

/// Widest value the codec carries, in bytes (320 bits): five inline limbs, no heap.
const MAX_WIDE_BYTES: usize = 40;

/// True balance in a fixed 320-bit integer. The legal range (264 bits) is enforced by
/// [`WideBalance::checked_add`] and [`WideBalance::check_legal`]; decode refuses more than 40 bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct WideBalance(U320);

impl From<U256> for WideBalance {
    fn from(v: U256) -> Self {
        Self::from_be_bytes(&v.to_be_bytes::<32>())
    }
}

impl WideBalance {
    /// A value of more than 40 bytes is not representable: it becomes `2^320-1`, which
    /// [`Self::check_legal`] refuses; it never truncates.
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        Self(U320::try_from_be_slice(bytes).unwrap_or(U320::MAX))
    }

    /// Minimal big-endian bytes; zero is the empty slice, as RLP writes it.
    pub fn to_be_bytes(&self) -> Vec<u8> {
        self.0.to_be_bytes_trimmed_vec()
    }

    /// The value mod 2^256: what BALANCE, SELFBALANCE and SELFDESTRUCT see in geth.
    pub fn low(&self) -> U256 {
        let l = self.0.as_limbs();
        U256::from_limbs([l[0], l[1], l[2], l[3]])
    }

    /// True when the value does not fit in 256 bits (geth: `BigBalance != nil`).
    pub fn is_wide(&self) -> bool {
        self.0.bit_len() > 256
    }

    pub fn check_legal(&self) -> Result<(), WideBalanceError> {
        if self.0.bit_len() > usize::try_from(MAX_WIDE_BITS).unwrap_or(usize::MAX) {
            return Err(WideBalanceError::AboveBound);
        }
        Ok(())
    }

    pub fn checked_add(&self, amount: U256) -> Result<Self, WideBalanceError> {
        self.checked_add_wide(&Self::from(amount))
    }

    /// `self + other` at full width (canonical v3 SELFDESTRUCT of a wide contract).
    pub fn checked_add_wide(&self, other: &Self) -> Result<Self, WideBalanceError> {
        let (sum, carry) = self.0.overflowing_add(other.0);
        let sum = Self(sum);
        if carry {
            return Err(WideBalanceError::AboveBound);
        }
        sum.check_legal()?;
        Ok(sum)
    }

    pub fn checked_sub(&self, amount: U256) -> Result<Self, WideBalanceError> {
        self.0
            .checked_sub(U320::from(amount))
            .map(Self)
            .ok_or(WideBalanceError::Underflow)
    }

    /// `Some` when the value fits in 256 bits.
    pub fn to_u256(&self) -> Option<U256> {
        (!self.is_wide()).then(|| self.low())
    }

    /// Minimal big-endian bytes on the stack, with the number of leading zero bytes to skip.
    fn trimmed(&self) -> ([u8; MAX_WIDE_BYTES], usize) {
        let be = self.0.to_be_bytes::<MAX_WIDE_BYTES>();
        (be, MAX_WIDE_BYTES - self.0.byte_len())
    }
}

impl Encodable for WideBalance {
    fn encode(&self, out: &mut dyn BufMut) {
        let (be, skip) = self.trimmed();
        be[skip..].encode(out);
    }

    fn length(&self) -> usize {
        let (be, skip) = self.trimmed();
        be[skip..].length()
    }
}

impl Decodable for WideBalance {
    /// Leading zeros are rejected as geth does ("non-canonical integer"); more than 40 bytes
    /// is `Overflow` (geth takes any length, but no real leaf is that wide).
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let payload = Header::decode_bytes(buf, false)?;
        if payload.first() == Some(&0) {
            return Err(RlpError::LeadingZero);
        }
        if payload.len() > MAX_WIDE_BYTES {
            return Err(RlpError::Overflow);
        }
        Ok(Self::from_be_bytes(payload))
    }
}

/// Kani harness, invariant 25 (`ci/kani.sh`), over the shipped `U320`. Bound: the low limb of
/// the balance and of the amount are symbolic (`u64`); the balance's upper three limbs are all ones and the
/// amount's are zero, so the carry out of limb 0 runs through the whole 256 bits.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Invariant 25: a wide balance never wraps: the sum keeps the carry, its low part is the wrapped sum.
    #[kani::proof]
    #[kani::unwind(42)]
    fn wide_add_never_wraps() {
        let a = U256::from_limbs([kani::any(), u64::MAX, u64::MAX, u64::MAX]);
        let b = U256::from_limbs([kani::any(), 0, 0, 0]);
        let s = WideBalance::from(a).checked_add(b).expect("below 2^264");
        let (low, carry) = a.overflowing_add(b);
        assert_eq!(s.low(), low);
        assert_eq!(s.is_wide(), carry);
    }
}
