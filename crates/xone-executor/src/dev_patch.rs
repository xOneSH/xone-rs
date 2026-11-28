//! `--dev` state fixtures (#2257): account changes that `anvil_setBalance` and the other dev
//! setters ask for, applied to the state of one dev block before its first transaction, as
//! `ApplyTIPSigningHardFork` is applied to its block. The block that carries a patch executes
//! the same way when it is built, imported and executed again (traces, receipts), so its state
//! root holds.
//!
//! The registry is empty on every node but a `--dev` one: only its producer installs patches,
//! keyed by block number and parent hash. With nothing installed, [`patch_for`] is one atomic
//! load.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_primitives::WideBalance;

/// The changes to one account; `None` keeps the field. A zero slot clears it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchAccount {
    pub balance: Option<WideBalance>,
    pub nonce: Option<u64>,
    pub code: Option<Bytes>,
    pub storage: BTreeMap<B256, U256>,
    /// Added to the balance after `balance` (`anvil_addBalance`).
    pub add: Option<U256>,
}

/// The changes one dev block applies before its transactions.
pub type DevPatch = BTreeMap<Address, PatchAccount>;

static ANY: AtomicBool = AtomicBool::new(false);

type Patches = BTreeMap<(u64, B256), Arc<DevPatch>>;

/// As `bal::HINTS`: the execution of a block reads what its producer left for it.
static PATCHES: Mutex<Patches> = Mutex::new(BTreeMap::new());

fn lock() -> std::sync::MutexGuard<'static, Patches> {
    PATCHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Merge `patch` into the one of block `number` on `parent` (later fields win).
pub fn install(number: u64, parent: B256, patch: DevPatch) {
    if patch.is_empty() {
        return;
    }
    let mut g = lock();
    let cur = g.entry((number, parent)).or_default();
    let merged = Arc::make_mut(cur);
    for (a, p) in patch {
        let e = merged.entry(a).or_default();
        if p.balance.is_some() {
            e.balance = p.balance;
            e.add = None;
        }
        if let Some(x) = p.add {
            match &e.balance {
                Some(b) => e.balance = Some(b.checked_add(x).unwrap_or_else(|_| b.clone())),
                None => e.add = Some(e.add.unwrap_or(U256::ZERO).saturating_add(x)),
            }
        }
        if p.nonce.is_some() {
            e.nonce = p.nonce;
        }
        if p.code.is_some() {
            e.code = p.code;
        }
        e.storage.extend(p.storage);
    }
    ANY.store(true, Ordering::Release);
}

/// Drop the patches of blocks above `number` (a dev chain taken back, #2257).
pub fn forget_above(number: u64) {
    lock().retain(|(n, _), _| *n <= number);
}

/// Every installed patch, by block number and parent hash.
pub fn all() -> Vec<((u64, B256), Arc<DevPatch>)> {
    lock().iter().map(|(k, v)| (*k, v.clone())).collect()
}

/// The patch of block `number` on `parent`, if a dev producer installed one.
pub fn patch_for(number: u64, parent: B256) -> Option<Arc<DevPatch>> {
    if !ANY.load(Ordering::Acquire) {
        return None;
    }
    lock().get(&(number, parent)).cloned()
}

/// `--dev` impersonated senders (#2270): the signing hash of a transaction that
/// `eth_sendTransaction` admitted for an impersonated account, carrying the dummy signature
/// `r = s = 1`, to that account. Recovery answers it instead of the address the dummy signature
/// recovers to, so the transaction executes as its sender when it is built, imported and executed
/// again. Empty on every node but a `--dev` one.
static SENDERS: Mutex<BTreeMap<B256, Address>> = Mutex::new(BTreeMap::new());
static ANY_SENDER: AtomicBool = AtomicBool::new(false);

fn senders_lock() -> std::sync::MutexGuard<'static, BTreeMap<B256, Address>> {
    SENDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record `from` as the sender of the impersonated transaction with signing hash `sighash`.
pub fn impersonate(sighash: B256, from: Address) {
    senders_lock().insert(sighash, from);
    ANY_SENDER.store(true, Ordering::Release);
}

/// The impersonated sender of `sighash`, if a dev node recorded one. One atomic load otherwise.
pub fn impersonated(sighash: B256) -> Option<Address> {
    if !ANY_SENDER.load(Ordering::Acquire) {
        return None;
    }
    senders_lock().get(&sighash).copied()
}

/// Every recorded impersonated sender.
pub fn senders() -> Vec<(B256, Address)> {
    senders_lock().iter().map(|(k, v)| (*k, *v)).collect()
}

/// Apply `patch` to `overlay` (before the first transaction of its block).
pub(crate) fn apply<S: xone_state::StateRead, E: crate::Env>(
    overlay: &mut crate::overlay::Overlay<'_, S, E>,
    patch: &DevPatch,
) {
    for (a, p) in patch {
        overlay.patch_account(
            *a,
            p.balance.as_ref(),
            p.add,
            p.nonce,
            p.code.as_ref(),
            &p.storage,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impersonated_senders_answer_by_signing_hash() {
        let h = B256::repeat_byte(0x7e);
        assert_eq!(impersonated(h), None);
        impersonate(h, Address::repeat_byte(3));
        assert_eq!(impersonated(h), Some(Address::repeat_byte(3)));
        assert_eq!(impersonated(B256::repeat_byte(0x7f)), None);
        assert!(senders().contains(&(h, Address::repeat_byte(3))));
    }

    #[test]
    fn patches_merge_per_block_and_stay_apart() {
        let parent = B256::repeat_byte(0xd7);
        let a = Address::repeat_byte(1);
        install(
            7_000_001,
            parent,
            BTreeMap::from([(
                a,
                PatchAccount {
                    balance: Some(WideBalance::from(U256::from(5))),
                    ..Default::default()
                },
            )]),
        );
        install(
            7_000_001,
            parent,
            BTreeMap::from([(
                a,
                PatchAccount {
                    nonce: Some(9),
                    ..Default::default()
                },
            )]),
        );
        let p = patch_for(7_000_001, parent).unwrap();
        assert_eq!(p[&a].balance, Some(WideBalance::from(U256::from(5))));
        assert_eq!(p[&a].nonce, Some(9));
        assert!(patch_for(7_000_001, B256::ZERO).is_none());
        assert!(patch_for(7_000_002, parent).is_none());
    }
}
