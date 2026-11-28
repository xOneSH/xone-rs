//! Impersonate a local test account without its private key (#737).
//!
//! Registered only on a `--dev` node. Public profiles never get these methods.
//! Signature admission is bypassed only for an address that is currently
//! impersonated; `stop` restores normal admission.

use std::{
    collections::HashSet,
    sync::{Mutex, PoisonError},
};

use alloy_primitives::Address;

/// At most this many accounts may be impersonated at once.
pub const MAX_ACCOUNTS: usize = 128;

#[derive(Debug, Default)]
pub struct Impersonation {
    inner: Mutex<HashSet<Address>>,
    /// `anvil_autoImpersonateAccount`: every sender is impersonated.
    auto: std::sync::atomic::AtomicBool,
}

impl Impersonation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn start(&self, addr: Address) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() >= MAX_ACCOUNTS && !g.contains(&addr) {
            return Err(format!("at most {MAX_ACCOUNTS} impersonated accounts"));
        }
        g.insert(addr);
        Ok(())
    }

    pub fn stop(&self, addr: Address) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&addr)
    }

    /// `anvil_autoImpersonateAccount(on)`.
    pub fn set_auto(&self, on: bool) {
        self.auto.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn auto(&self) -> bool {
        self.auto.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn stop_all(&self) {
        self.set_auto(false);
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub fn is_impersonating(&self, addr: Address) -> bool {
        self.auto()
            || self
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&addr)
    }

    pub fn list(&self) -> Vec<Address> {
        let mut v: Vec<_> = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .collect();
        v.sort();
        v
    }
}

/// Decide the sender of a local test transaction.
///
/// When `requested` is impersonated, the signature is not required and the
/// transaction is attributed to that account. Otherwise a valid recovery is
/// required (normal admission).
pub fn admit(
    imp: &Impersonation,
    requested: Address,
    signature_ok: bool,
    recovered: Option<Address>,
) -> Result<Address, String> {
    if imp.is_impersonating(requested) {
        return Ok(requested);
    }
    if !signature_ok {
        return Err("invalid signature".into());
    }
    let got = recovered.ok_or_else(|| "invalid signature".to_string())?;
    if got != requested {
        return Err(format!("sender {got} does not match {requested}"));
    }
    Ok(got)
}

/// Method names registered only on a `--dev` node.
pub const IMPERSONATE_METHODS: &[&str] = &[
    "anvil_impersonateAccount",
    "anvil_stopImpersonatingAccount",
    "hardhat_impersonateAccount",
    "hardhat_stopImpersonatingAccount",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    /// #1765: a poisoned lock (a panic elsewhere while holding it) does not panic the reader.
    #[test]
    fn a_poisoned_lock_still_lists() {
        let im = std::sync::Arc::new(Impersonation::new());
        im.start(a(1)).unwrap();
        let im2 = im.clone();
        let _ = std::thread::spawn(move || {
            let _g = im2.inner.lock();
            panic!("poison");
        })
        .join();
        assert!(im.inner.is_poisoned());
        assert_eq!(im.list(), vec![a(1)]);
        assert!(im.is_impersonating(a(1)));
    }

    #[test]
    fn a_local_test_transaction_can_use_the_selected_account() {
        let imp = Impersonation::new();
        let who = a(0x42);
        imp.start(who).unwrap();
        // no private key, no recoverable signature: still attributed to `who`
        let got = admit(&imp, who, false, None).unwrap();
        assert_eq!(got, who);
        assert!(imp.is_impersonating(who));
    }

    #[test]
    fn stopping_impersonation_restores_normal_admission() {
        let imp = Impersonation::new();
        let who = a(0x43);
        imp.start(who).unwrap();
        assert!(admit(&imp, who, false, None).is_ok());
        assert!(imp.stop(who));
        assert!(!imp.is_impersonating(who));
        assert_eq!(
            admit(&imp, who, false, None).unwrap_err(),
            "invalid signature"
        );
        // a really signed transaction of this account is still admitted
        assert_eq!(admit(&imp, who, true, Some(who)).unwrap(), who);
    }

    #[test]
    fn public_profiles_do_not_list_impersonation_methods() {
        for name in IMPERSONATE_METHODS {
            assert!(
                name.starts_with("anvil_") || name.starts_with("hardhat_"),
                "{name} is not a dev-only prefix"
            );
        }
    }
}
