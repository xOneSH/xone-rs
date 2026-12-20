//! Devnet slice of the PQ transaction type `0x50` (`docs/plans/decisions/3851.md`), built
//! only with the `pq-devnet` feature, which `bin/xone` does not enable. Everything here is off
//! unless [`XdcRules::pq_tx`] is set, which only a scheduled `pqTxBlock` row does, and no shipped
//! genesis has one. Block decoding ([`crate::tx::decode_rules`]) and the stored-body decode reach
//! [`decode`] only under that rule; every other decode still refuses `0x50` as an unknown type.
//! Block execution runs a `0x50` on revm ([`in_block`]: validation against the block state, the
//! registry writes and [`pq_gas_split`]); with the evm2 backend it falls back to revm. Modes 0 and 1
//! only; the PQ part is checked by xone-evm's devnet verifier (the `pq-devnet` precompile code),
//! the secp256k1 part by `ecrecover`. A mode 1 to 0x89 from a 0x88 candidate takes the sign route
//! instead of the EVM ([`sign_in_block`]). Decision 3c ([`refuses_registration_while_delegated`])
//! runs in [`validate_at`]; decision 2a ([`refuses_secp256k1_authorization`]) is not called from
//! block execution yet. The pool admits a `0x50` through [`transition_at`] and [`validate_at`]
//! (`xone-builder` `txpool::pq`); The RPC prices a
//! call message as a `0x50` with [`message_gas`]; a native evm2 arm is a later slice.

use alloy_primitives::{Address, B256, U256};
use xone_evm::spec::XdcRules;
use xone_primitives::pq_tx::{self, PqTx, PqTxError, MODE_REGISTER, PQ_TX_TYPE};
use xone_primitives::{CryptoError, PqVerifier};

use crate::tx::{AccessItem, Tx, TxError};

struct DevnetVerifier(u16);

impl PqVerifier for DevnetVerifier {
    fn algorithm(&self) -> u16 {
        self.0
    }

    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if ctx.is_empty() && xone_evm::precompiles::pq_devnet_verify(self.0, key, msg, sig) {
            Ok(())
        } else {
            Err(CryptoError::Mismatch)
        }
    }
}

/// Decode a type `0x50` transaction and recover its sender from the secp256k1 part: the strict
/// [`PqTx::decode`] (exact RLP, mode 0 or 1, FIPS key and signature sizes) and the chain id. The
/// fork gate is the caller's ([`crate::tx::decode_rules`]). No PQ check and no state read happen
/// here ([`validate`] does both).
pub fn decode(raw: &[u8], chain_id: u64) -> Result<(Tx, PqTx), TxError> {
    match raw.first() {
        Some(&PQ_TX_TYPE) => {}
        Some(t) => return Err(TxError::Type(*t)),
        None => return Err(TxError::Rlp("empty".into())),
    }
    let t = PqTx::decode(raw).map_err(|e| TxError::Rlp(e.to_string()))?;
    if t.chain_id != chain_id {
        return Err(TxError::ChainId {
            have: t.chain_id,
            want: chain_id,
        });
    }
    let from = t.sender().map_err(|_| TxError::Signature)?;
    let tx = Tx {
        ty: PQ_TX_TYPE,
        chain_id: Some(t.chain_id),
        nonce: t.nonce,
        gas_price: t.max_fee,
        priority_fee: Some(t.max_priority_fee),
        gas: t.gas,
        to: t.to.to().copied(),
        value: t.value,
        data: t.data.clone(),
        access_list: t
            .access_list
            .iter()
            .map(|i| AccessItem {
                address: i.address,
                keys: i.keys.clone(),
            })
            .collect(),
        from,
        blob_fee_cap: None,
        blob_hashes: vec![],
        authorizations: vec![],
        authorities: vec![],
        frame: None,
    };
    Ok((tx, t))
}

/// The mode transition and both signatures of `t` from `sender`, against the registry read by
/// `sload` (storage of [`pq_tx::PQ_REGISTRY_ADDRESS`]). Returns the registry slot writes (mode 0) or
/// none (mode 1).
pub fn validate(
    t: &PqTx,
    sender: Address,
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    validate_with(&DevnetVerifier(t.pq_alg), t, sender, rules, sload)
}

/// [`validate`] with the PQ verifier as an argument (tests stand in for a real signature).
fn validate_with(
    pq: &dyn PqVerifier,
    t: &PqTx,
    sender: Address,
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    let writes = transition_with(t, sender, rules, &sload)?;
    let current = pq_tx::read_entry(sender, &sload);
    let on = rules.pq_tx;
    pq_tx::verify(t, sender, current.as_ref(), pq, &|alg| {
        on && rules.pq_account_allowed(alg)
    })?;
    Ok(writes)
}

/// Every state check of [`validate_with`] and none of the signatures: the freeze, the owner of the
/// key and the mode transition, reading the registry through `sload`.
fn transition_with(
    t: &PqTx,
    sender: Address,
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    // the chain PQ policy names the account schemes: one check for the pool, which runs this
    // before any verify, and for block execution
    if !rules.pq_account_allowed(t.pq_alg) {
        return Err(PqTxError::Transition(
            "the scheme is not in the account list of the chain PQ policy",
        ));
    }
    let current = pq_tx::read_entry(sender, &sload);
    // P2 (`governance-activation.md` section 5a): no exception for a registration. Under the
    // freeze only an already registered account sends 0x50; the dormant-backup commitment reveal
    // is not built, so an unregistered account has no way in.
    if rules.ecdsa_freeze && t.mode == MODE_REGISTER && current.is_none() {
        return Err(PqTxError::Transition("registration is frozen"));
    }
    let owner = if t.mode == MODE_REGISTER {
        Address::from_word(B256::from(sload(pq_tx::owner_slot(&t.pq_public_key))))
    } else {
        Address::ZERO
    };
    pq_tx::transition(t, sender, current.as_ref(), owner)
}

/// Decision 3c (`pq-tx-type.md` section 5): a mode 0 registration is refused while the sender's
/// code `sender_code` is a delegation indicator, EIP-7702 `0xef0100` or EIP-7851 `0xef0101`
/// followed by a 20-byte address. Only when `rules.pq_tx`.
pub fn refuses_registration_while_delegated(
    rules: &XdcRules,
    mode: u8,
    sender_code: &[u8],
) -> bool {
    rules.pq_tx
        && mode == MODE_REGISTER
        && xone_evm::self_delegate::delegate_of(sender_code).is_some()
}

/// [`validate`] after the 3c refusal: no registry writes are returned for a delegated sender.
/// `sender_code` and `sload` read the state immediately before the transaction (in a block, after
/// the earlier transactions, so a delegation cleared earlier in the same block counts as cleared).
/// Admission and execution, once wired, call this and not [`validate`], so the refusal holds at
/// both (V-A16).
pub fn validate_at(
    t: &PqTx,
    sender: Address,
    sender_code: &[u8],
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    validate_at_with(
        &DevnetVerifier(t.pq_alg),
        t,
        sender,
        sender_code,
        rules,
        sload,
    )
}

fn validate_at_with(
    pq: &dyn PqVerifier,
    t: &PqTx,
    sender: Address,
    sender_code: &[u8],
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    if refuses_registration_while_delegated(rules, t.mode, sender_code) {
        return Err(PqTxError::Transition("sender is an EIP-7702 delegation"));
    }
    validate_with(pq, t, sender, rules, sload)
}

/// The state part of [`validate_at`] without the two signatures: the 3c refusal, the freeze, the
/// owner of the key and the mode transition. The pool runs it before it spends a PQ verify on the
/// transaction (F13: cheap checks first); [`validate_at`] repeats it, so passing it admits nothing.
pub fn transition_at(
    t: &PqTx,
    sender: Address,
    sender_code: &[u8],
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    if refuses_registration_while_delegated(rules, t.mode, sender_code) {
        return Err(PqTxError::Transition("sender is an EIP-7702 delegation"));
    }
    transition_with(t, sender, rules, sload)
}

/// The price of one `0x5050` registry word under `rules`: the network's own cold `SSTORE` and
/// `SLOAD` schedule ([`xone_evm::gas::gas_params`]), so the registry pays what a contract storage
/// word pays on the same block (`pq-tx-type.md` section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryPrice {
    /// A word written from zero to non-zero, regular gas: `SSTORE` set plus the cold access.
    pub set: u64,
    /// The same word's EIP-8037 state gas (64 bytes at the fork's cost per state byte); 0 before
    /// Amsterdam.
    pub set_state: u64,
    /// Any other word written: `SSTORE` reset plus the cold access. No state gas.
    pub reset: u64,
    /// A word read and not written: a cold `SLOAD`. No state gas.
    pub read: u64,
}

/// [`RegistryPrice`] of `rules`: 22,100 / 0 / 5,000 / 2,100 from Berlin to Osaka, and 12,100 /
/// 97,920 / 12,100 / 2,100 from Amsterdam (EIP-8038 access prices, EIP-8037 state gas).
pub fn registry_price(rules: &XdcRules) -> RegistryPrice {
    use xone_evm::backend::context_interface::cfg::gas_params::GasId;
    let g = xone_evm::gas::gas_params(rules);
    let cold = g.sstore_static_gas().saturating_add(g.cold_storage_cost());
    RegistryPrice {
        set: cold.saturating_add(g.sstore_set_without_load_cost()),
        // revm's table holds it from Amsterdam only (64 bytes at the fork's cost per state byte)
        set_state: g.get(GasId::sstore_set_state_gas()),
        reset: cold.saturating_add(g.sstore_reset_without_cold_load_cost()),
        read: g
            .warm_storage_read_cost()
            .saturating_add(g.cold_storage_additional_cost()),
    }
}

/// The intrinsic gas of a type `0x50` on top of the type 2 intrinsic gas, in the two EIP-8037
/// dimensions. `state` is 0 before Amsterdam.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PqGas {
    /// Added to the intrinsic regular gas and the EIP-7623 floor
    /// ([`xone_evm::handler::XdcChain::pq_gas`]).
    pub regular: u64,
    /// Added to the intrinsic state gas ([`xone_evm::handler::XdcChain::pq_state_gas`]).
    pub state: u64,
}

/// What block execution applies for a type `0x50` transaction besides the EVM call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InBlock {
    /// Registry slot writes (mode 0), applied whatever the call's outcome.
    pub writes: Vec<(B256, U256)>,
    /// The intrinsic gas on top of type 2: see [`pq_gas_split`].
    pub gas: PqGas,
}

/// Block execution of the type `0x50` transaction `raw` from `sender` (the decoded sender): decode
/// it again (the [`Tx`] carries no PQ part), then [`validate_at`] against the state immediately
/// before it (`sender_code`, and `sload` reading [`pq_tx::PQ_REGISTRY_ADDRESS`] in the block
/// overlay, so a registration earlier in the same block counts). An error makes the block invalid.
pub fn in_block(
    raw: &[u8],
    chain_id: u64,
    sender: Address,
    sender_code: &[u8],
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<InBlock, String> {
    let (tx, t) = decode(raw, chain_id).map_err(|e| e.to_string())?;
    if tx.from != sender {
        return Err("type 0x50 sender mismatch".into());
    }
    let writes = validate_at(&t, sender, sender_code, rules, &sload).map_err(|e| e.to_string())?;
    let gas = pq_gas_split(&t, rules, &writes, &sload);
    Ok(InBlock { writes, gas })
}

/// Block execution of a type `0x50` on the 0x89 sign route (from `TIPSigning`; the caller has
/// checked the sender is a 0x88 candidate, [`crate::hybrid::refuses_pq_route`]). The route skips
/// the EVM, so the whole check is here: mode 1 only (a registration writes the registry, which the
/// route does not), then both signatures against the registered key read by `sload`. The route
/// then applies the classical sign effect: no gas, no fee, the nonce up by one and one log of
/// 0x89. An error makes the block invalid.
pub fn sign_in_block(
    raw: &[u8],
    chain_id: u64,
    sender: Address,
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<(), String> {
    let (tx, t) = decode(raw, chain_id).map_err(|e| e.to_string())?;
    if tx.from != sender {
        return Err("type 0x50 sender mismatch".into());
    }
    if t.mode != pq_tx::MODE_HYBRID {
        return Err("type 0x50 to 0x89: only mode 1 takes the sign route".into());
    }
    validate(&t, sender, rules, sload)
        .map(drop)
        .map_err(|e| e.to_string())
}

/// [`pq_gas_split`] as one number, regular plus state: what the transaction's gas limit must cover
/// on top of the type 2 intrinsic gas.
pub fn pq_gas(
    t: &PqTx,
    rules: &XdcRules,
    writes: &[(B256, U256)],
    sload: impl Fn(B256) -> U256,
) -> u64 {
    let g = pq_gas_split(t, rules, writes, sload);
    g.regular.saturating_add(g.state)
}

/// The intrinsic gas of a type `0x50` transaction on top of the type 2 intrinsic gas. Devnet
/// prices for the signature (`pq-tx-type.md` section 4 leaves the verify gas open); the registry
/// at the network's storage price ([`registry_price`]):
/// - `auth` and `pq_public_key` bytes at the non-zero calldata rate (regular);
/// - the PQ verify at its precompile price ([`xone_evm::precompiles::pq_devnet_verify_gas`]) over
///   the bytes the PQ part signs (`PqTx::pq_message`) (regular);
/// - every registry word written (mode 0: the entry, the key words and the owner slot, 63 for
///   ML-DSA-65): from zero at `set` regular plus `set_state` state gas, otherwise at `reset`;
/// - every registry word read and not written at `read` (mode 1: the entry and the registered key
///   words, 62 for ML-DSA-65) (regular).
pub fn pq_gas_split(
    t: &PqTx,
    rules: &XdcRules,
    writes: &[(B256, U256)],
    sload: impl Fn(B256) -> U256,
) -> PqGas {
    let bytes = u64::try_from(t.auth.len() + t.pq_public_key.len()).unwrap_or(u64::MAX);
    // `M'` is `M_c` and the 20-byte sender (`PqTx::pq_message`)
    let verify = xone_evm::precompiles::pq_devnet_verify_gas(
        t.pq_alg,
        t.hybrid_preimage().len() + 20,
        rules.pq_fixed_verify,
    );
    let price = registry_price(rules);
    let (registry, state) = if t.mode == MODE_REGISTER {
        let set = u64::try_from(writes.iter().filter(|(k, _)| sload(*k).is_zero()).count())
            .unwrap_or(u64::MAX);
        let reset = u64::try_from(writes.len()).unwrap_or(u64::MAX) - set;
        (
            set.saturating_mul(price.set)
                .saturating_add(reset.saturating_mul(price.reset)),
            set.saturating_mul(price.set_state),
        )
    } else {
        let key = xone_primitives::pq_sizes(t.pq_alg).map_or(0, |s| s.public_key);
        let words = 1 + u64::try_from(key.div_ceil(32)).unwrap_or(u64::MAX);
        (words.saturating_mul(price.read), 0)
    };
    PqGas {
        regular: bytes
            .saturating_mul(rules.non_zero_calldata_gas)
            .saturating_add(verify)
            .saturating_add(registry),
        state,
    }
}

/// The [`pq_gas_split`] of a call message that stands for the type `0x50` `t` from `sender`
/// (`eth_call`, `eth_estimateGas`; `crate::call::PqCall`). `t` carries the fields of the message;
/// its `auth` becomes one of the fixed size of `pq_alg` (65 bytes and the PQ signature) and, in
/// mode 0, its key one of the FIPS size, so the bytes, the verify and the registry words are
/// priced as the block prices them, the registry words against `sload`. The registry rules (mode 0
/// from a registered account, mode 1 from an unregistered one) are not checked here: the pool and
/// the block refuse such a transaction.
pub fn message_gas(
    mut t: PqTx,
    sender: Address,
    rules: &XdcRules,
    sload: impl Fn(B256) -> U256,
) -> Result<PqGas, String> {
    if !rules.pq_tx {
        return Err("transaction type not supported: type 0x50 is not active at this block".into());
    }
    let sizes = xone_primitives::pq_sizes(t.pq_alg);
    t.auth = vec![0; xone_primitives::hybrid_signature_len(t.pq_alg).unwrap_or(0)].into();
    if t.mode == MODE_REGISTER {
        t.pq_public_key = vec![0; sizes.map_or(0, |s| s.public_key)].into();
    }
    // the strict decoder's checks of the mode, the algorithm and the sizes
    PqTx::decode(&t.encode()).map_err(|e| e.to_string())?;
    let writes = if t.mode == MODE_REGISTER {
        pq_tx::registry_writes(sender, t.pq_alg, &t.pq_public_key)
    } else {
        vec![]
    };
    Ok(pq_gas_split(&t, rules, &writes, sload))
}

/// Decision 2a (`pq-tx-type.md` section 5): an EIP-7702 authorization signed only with secp256k1
/// is invalid when `authority` has a non-zero registry entry (`sload` reads
/// [`pq_tx::PQ_REGISTRY_ADDRESS`]). In the first activation every authorization for a registered
/// account is refused. Only when `rules.pq_tx`.
pub fn refuses_secp256k1_authorization(
    rules: &XdcRules,
    authority: Address,
    sload: impl Fn(B256) -> U256,
) -> bool {
    rules.pq_tx && !sload(pq_tx::entry_slot(authority)).is_zero()
}

/// Candidate rule P2: with `rules.ecdsa_freeze`, every type `0x00`-`0x04` transaction is
/// invalid, whoever sends it. Type `0x04` carries the authorization tuples, so this covers them.
/// Type `0x06` (EIP-8141) can verify with secp256k1 but only exists where `bogota` is on, which no
/// XDC row sets; it is not refused here. A registered account's escape is type `0x50`, whose mode
/// 0 registration [`validate`] refuses from an unregistered account under the freeze.
pub fn refuses_frozen(rules: &XdcRules, ty: u8) -> bool {
    rules.ecdsa_freeze && ty <= 4
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;

    use alloy_primitives::{keccak256, Bytes, TxKind};
    use k256::ecdsa::SigningKey;
    use xone_chainspec::Network;
    use xone_evm::spec::rules;
    use xone_primitives::pq_sizes;
    use xone_primitives::pq_tx::{registry_writes, MODE_HYBRID};

    use super::*;

    fn signed(chain_id: u64, mode: u8, key: &[u8]) -> (PqTx, Address) {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let p = sk.verifying_key().to_encoded_point(false);
        let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
        let mut t = PqTx {
            chain_id,
            nonce: 0,
            max_priority_fee: U256::from(1),
            max_fee: U256::from(2),
            gas: 50_000,
            to: TxKind::Call(Address::with_last_byte(9)),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            mode,
            pq_alg: 0x0002,
            pq_public_key: if mode == MODE_REGISTER {
                Bytes::copy_from_slice(key)
            } else {
                Bytes::new()
            },
            auth: Bytes::new(),
        };
        let (sig, id) = sk
            .sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
        let mut auth = sig.to_bytes().to_vec();
        auth.push(id.to_byte());
        auth.resize(65 + 3_309, 0); // a PQ part that verifies under no key
        t.auth = auth.into();
        (t, from)
    }

    fn on(chain: Network) -> XdcRules {
        let mut r = rules(&chain.spec(), 0).unwrap();
        r.pq_tx = true;
        r
    }

    /// The rules at block 0 of the devnet spec with Prague, or Amsterdam, from 0.
    fn devnet_at(amsterdam: bool) -> XdcRules {
        let mut s = xone_chainspec::devnet();
        s.eip1559 = xone_chainspec::ForkBlock::At(0);
        s.prague = xone_chainspec::ForkBlock::At(0);
        if amsterdam {
            s.amsterdam = xone_chainspec::ForkBlock::At(0);
        }
        let mut r = rules(&s, 0).unwrap();
        r.pq_tx = true;
        r
    }

    /// The registry pays the network's storage price, as literals. Before Amsterdam a set
    /// is 22,100 (20,000 + the 2,100 cold access) and no state gas; from Amsterdam it is 12,100
    /// regular (EIP-8038 10,000 write + 2,100 cold access) plus 97,920 state gas (EIP-8037, 64
    /// bytes at 1,530), the same split a contract `SSTORE` 0 to 1 pays.
    #[test]
    fn registry_price_follows_the_network_storage_schedule() {
        let price = |set, set_state, reset, read| RegistryPrice {
            set,
            set_state,
            reset,
            read,
        };
        assert_eq!(
            registry_price(&devnet_at(false)),
            price(22_100, 0, 5_000, 2_100)
        );
        assert_eq!(
            registry_price(&devnet_at(true)),
            price(12_100, 97_920, 12_100, 2_100)
        );
        // the 5051 row: Amsterdam from block 4,500 (canonical ladder)
        let qnet = Network::Qnet.spec();
        assert_eq!(
            registry_price(&rules(&qnet, 4_499).unwrap()).set_state,
            0,
            "before Amsterdam"
        );
        assert_eq!(
            registry_price(&rules(&qnet, 4_500).unwrap()),
            price(12_100, 97_920, 12_100, 2_100)
        );
    }

    /// An ML-DSA-65 registration (63 new words) and a mode 1 (62 words read) in both dimensions.
    /// The signature part is the same on both sides of Amsterdam; only the registry moves.
    #[test]
    fn pq_gas_splits_registry_writes_into_regular_and_state_gas() {
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        for (amsterdam, set, set_state) in [(false, 22_100, 0), (true, 12_100, 97_920)] {
            let r = devnet_at(amsterdam);
            let (t, from) = signed(r.chain_id, MODE_REGISTER, &key);
            let writes = registry_writes(from, 0x0002, &key);
            assert_eq!(writes.len(), 63);
            let sig = pq_gas_split(&t, &r, &[], |_| U256::ZERO).regular;
            let empty = |_| U256::ZERO;
            let g = pq_gas_split(&t, &r, &writes, empty);
            assert_eq!(
                g,
                PqGas {
                    regular: sig + 63 * set,
                    state: 63 * set_state,
                },
                "amsterdam {amsterdam}"
            );
            assert_eq!(pq_gas(&t, &r, &writes, empty), g.regular + g.state);
            // two words already set are resets: regular at the reset price, no state gas
            let pre: HashMap<B256, U256> = writes
                .iter()
                .take(2)
                .map(|(k, _)| (*k, U256::ONE))
                .collect();
            let sload = |k: B256| pre.get(&k).copied().unwrap_or(U256::ZERO);
            let reset = registry_price(&r).reset;
            assert_eq!(
                pq_gas_split(&t, &r, &writes, sload),
                PqGas {
                    regular: sig + 61 * set + 2 * reset,
                    state: 61 * set_state,
                }
            );
            // mode 1 reads 62 words (entry and 61 key words) and creates no state
            let (h, _) = signed(r.chain_id, MODE_HYBRID, &key);
            let g = pq_gas_split(&h, &r, &[], empty);
            let other = pq_gas_split(&h, &devnet_at(!amsterdam), &[], empty);
            assert_eq!((g.regular, g.state), (other.regular, 0));
        }
        // the literal totals for 63 new words: 1,392,300 regular before Amsterdam; 762,300
        // regular and 6,168,960 state from it
        assert_eq!(63 * 22_100, 1_392_300);
        assert_eq!((63 * 12_100, 63 * 97_920), (762_300, 6_168_960));
    }

    /// A chain PQ policy without the transaction's scheme refuses it in the transition the pool runs
    /// before any verify and in the full check block execution runs, even with a PQ verifier that
    /// accepts everything; with the scheme in the list both get past the list.
    #[test]
    fn an_id_outside_the_policy_account_list_is_refused_before_any_verify() {
        struct Yes;
        impl PqVerifier for Yes {
            fn algorithm(&self) -> u16 {
                0x0002
            }
            fn verify(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<(), CryptoError> {
                Ok(())
            }
        }
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        let mut r = devnet_at(false);
        let (t, from) = signed(r.chain_id, MODE_REGISTER, &key);
        let empty = |_: B256| U256::ZERO;
        let refused = || {
            PqTxError::Transition("the scheme is not in the account list of the chain PQ policy")
        };
        assert!(r.pq_account_allowed(0x0002), "no policy: the table decides");
        assert!(transition_at(&t, from, &[], &r, empty).is_ok());
        assert!(validate_at_with(&Yes, &t, from, &[], &r, empty).is_ok());
        r.pq_account_mask = Some(1 << 3); // ML-DSA-87 only
        assert_eq!(transition_at(&t, from, &[], &r, empty), Err(refused()));
        assert_eq!(
            validate_at_with(&Yes, &t, from, &[], &r, empty),
            Err(refused())
        );
        assert_eq!(validate_at(&t, from, &[], &r, empty), Err(refused()));
        r.pq_account_mask = Some(1 << 2 | 1 << 3);
        assert!(transition_at(&t, from, &[], &r, empty).is_ok());
        assert!(validate_at_with(&Yes, &t, from, &[], &r, empty).is_ok());
        r.pq_account_mask = Some(0);
        assert_eq!(transition_at(&t, from, &[], &r, empty), Err(refused()));
    }

    /// the block decode refuses `0x50` as an unknown type on every network row (none has the
    /// rule), and admits it only under the rule.
    #[test]
    fn refused_as_unknown_without_the_rule_on_every_network() {
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        let block = |raw: &[u8], id: u64, pq_tx: bool| {
            crate::tx::decode_rules(
                raw,
                id,
                None,
                true,
                xone_evm::frame::Profile::Hegota0,
                pq_tx,
            )
        };
        for net in Network::ALL {
            let spec = net.spec();
            let Ok(r) = rules(&spec, 0) else { continue };
            let (t, from) = signed(spec.chain_id, MODE_REGISTER, &key);
            assert_eq!(
                block(&t.encode(), spec.chain_id, r.pq_tx).unwrap_err(),
                TxError::Type(PQ_TX_TYPE),
                "{}",
                net.name()
            );
            assert_eq!(
                block(&t.encode(), spec.chain_id, true).map(|t| t.from),
                Ok(from)
            );
        }
    }

    #[test]
    fn decodes_with_the_flag_and_recovers_the_sender() {
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        let r = on(Network::Mainnet);
        let (t, from) = signed(r.chain_id, MODE_REGISTER, &key);
        let (tx, back) = decode(&t.encode(), r.chain_id).unwrap();
        assert_eq!((tx.ty, tx.from, back), (PQ_TX_TYPE, from, t.clone()));
        assert!(matches!(
            decode(&t.encode(), r.chain_id + 1),
            Err(TxError::ChainId { .. })
        ));
        assert_eq!(
            decode(&[0x02, 0xc0], r.chain_id).unwrap_err(),
            TxError::Type(2)
        );
        // the PQ part is checked by the devnet verifier and fails here
        assert_eq!(
            validate(&t, from, &r, |_| U256::ZERO),
            Err(PqTxError::Verify(CryptoError::Mismatch))
        );
        // mode 1 from a classical account fails before any signature check
        let (h, _) = signed(r.chain_id, MODE_HYBRID, &key);
        assert_eq!(
            validate(&h, from, &r, |_| U256::ZERO),
            Err(PqTxError::Transition("account is not hybrid"))
        );
    }

    /// Accepts any PQ part: stands in for an ML-DSA-65 signature, which nothing in this crate
    /// can produce. The secp256k1 part is still checked for real.
    struct AcceptPq;

    impl PqVerifier for AcceptPq {
        fn algorithm(&self) -> u16 {
            0x0002
        }

        fn verify(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    fn designator() -> Vec<u8> {
        let mut c = vec![0xef, 0x01, 0x00];
        c.extend_from_slice(&[0xaa; 20]);
        c
    }

    #[test]
    fn va16_registration_while_delegated_is_refused_with_no_writes() {
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        let r = on(Network::Mainnet);
        let (t, from) = signed(r.chain_id, MODE_REGISTER, &key);
        // both signatures pass (PQ part stubbed), so only the delegation refuses it
        assert_eq!(
            validate_at_with(&AcceptPq, &t, from, &designator(), &r, |_| U256::ZERO),
            Err(PqTxError::Transition("sender is an EIP-7702 delegation"))
        );
        assert_eq!(
            validate_at(&t, from, &designator(), &r, |_| U256::ZERO),
            Err(PqTxError::Transition("sender is an EIP-7702 delegation"))
        );
        // the EIP-7851 `0xef0101` indicator is a delegation too
        let mut retired = designator();
        retired[2] = 0x01;
        assert!(refuses_registration_while_delegated(
            &r,
            MODE_REGISTER,
            &retired
        ));
        // only the exact 23-byte indicator forms, and only mode 0
        let mut long = designator();
        long.push(0);
        for code in [&long[..], &designator()[..22], &[0xef, 0x01, 0x01][..]] {
            assert!(!refuses_registration_while_delegated(
                &r,
                MODE_REGISTER,
                code
            ));
        }
        assert!(!refuses_registration_while_delegated(
            &r,
            MODE_HYBRID,
            &designator()
        ));
    }

    #[test]
    fn va17_registration_after_the_designator_is_cleared_is_accepted() {
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        let r = on(Network::Mainnet);
        let (t, from) = signed(r.chain_id, MODE_REGISTER, &key);
        assert_eq!(
            validate_at_with(&AcceptPq, &t, from, &[], &r, |_| U256::ZERO),
            Ok(registry_writes(from, 0x0002, &key))
        );
        // with the devnet verifier the placeholder PQ part fails after the guard, as in `validate`
        assert_eq!(
            validate_at(&t, from, &[], &r, |_| U256::ZERO),
            Err(PqTxError::Verify(CryptoError::Mismatch))
        );
    }

    #[test]
    fn a_secp256k1_authorization_for_a_registered_authority_is_refused() {
        let reg = Address::with_last_byte(7);
        let st: HashMap<B256, U256> = registry_writes(reg, 0x0002, &[1u8; 1_952])
            .into_iter()
            .collect();
        let sload = |s| st.get(&s).copied().unwrap_or(U256::ZERO);
        let r = on(Network::Mainnet);
        assert!(refuses_secp256k1_authorization(&r, reg, sload));
        assert!(!refuses_secp256k1_authorization(
            &r,
            Address::with_last_byte(8),
            sload
        ));
    }

    #[test]
    fn the_7702_guards_refuse_nothing_without_the_flag_on_every_network() {
        let reg = Address::with_last_byte(7);
        let st: HashMap<B256, U256> = registry_writes(reg, 0x0002, &[1u8; 1_952])
            .into_iter()
            .collect();
        let sload = |s| st.get(&s).copied().unwrap_or(U256::ZERO);
        for net in Network::ALL {
            let Ok(r) = rules(&net.spec(), 0) else {
                continue;
            };
            assert!(!r.pq_tx);
            assert!(
                !refuses_registration_while_delegated(&r, MODE_REGISTER, &designator()),
                "{}",
                net.name()
            );
            assert!(
                !refuses_secp256k1_authorization(&r, reg, sload),
                "{}",
                net.name()
            );
        }
    }

    #[test]
    fn every_classical_type_is_refused_under_the_freeze_flag_only() {
        let off = rules(&Network::Mainnet.spec(), 0).unwrap();
        let mut frozen = off.clone();
        frozen.ecdsa_freeze = true;
        for ty in 0..=4u8 {
            assert!(!refuses_frozen(&off, ty));
            assert!(refuses_frozen(&frozen, ty));
        }
        assert!(!refuses_frozen(&frozen, PQ_TX_TYPE));
    }

    #[test]
    fn freeze_refuses_registration_from_an_unregistered_account() {
        let key = vec![1u8; pq_sizes(0x0002).unwrap().public_key];
        let mut r = on(Network::Mainnet);
        let (t, from) = signed(r.chain_id, MODE_REGISTER, &key);
        let verify_first = Err(PqTxError::Verify(CryptoError::Mismatch));
        assert_eq!(validate(&t, from, &r, |_| U256::ZERO), verify_first);
        r.ecdsa_freeze = true;
        assert_eq!(
            validate(&t, from, &r, |_| U256::ZERO),
            Err(PqTxError::Transition("registration is frozen"))
        );
    }
}
