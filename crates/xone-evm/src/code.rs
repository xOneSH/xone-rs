//! Contract code as the engine runs it: the deployed bytes plus the engine's analysis (jump
//! destinations and padding), made once and shared by hash.
//!
//! The executor keeps analysed code in its cache and hands it to the engine on every account
//! load; with [`Code`] it never names the engine's bytecode type. revm's `Bytecode` is the one
//! representation: a clone is a reference count, and [`Code::into_revm`] is a move.

use alloy_primitives::Bytes;
use revm::bytecode::Bytecode;

/// Analysed contract code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Code(Bytecode);

impl Code {
    /// No code.
    pub fn empty() -> Self {
        Self(Bytecode::new())
    }

    /// Analyse deployed bytes. Code with the EIP-7702 prefix but a bad length runs as legacy code
    /// (it starts with 0xef, so it halts at once) rather than panicking.
    pub fn analyse(b: Bytes) -> Self {
        Self(Bytecode::new_raw_checked(b.clone()).unwrap_or_else(|_| Bytecode::new_legacy(b)))
    }

    /// revm code as a fork before Prague runs it: an EIP-7702 designator (0xef0100 and an
    /// address) is plain code there, which halts at its 0xef, not a delegation to follow (geth
    /// resolves designators only under `IsPrague`). Before Prague no transaction can write one;
    /// it reaches the state through a genesis allocation or a call's state override.
    pub fn before_prague(b: Bytecode) -> Bytecode {
        if b.is_eip7702() {
            Bytecode::new_legacy(b.original_bytes())
        } else {
            b
        }
    }

    /// The code as deployed, without analysis padding.
    pub fn original_bytes(&self) -> Bytes {
        self.0.original_bytes()
    }

    /// The revm adapter: the engine's own bytecode.
    #[inline]
    pub fn into_revm(self) -> Bytecode {
        self.0
    }
}
