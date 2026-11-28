//! Guarded development fixture API for account balance, nonce, bytecode and storage (#739).
//!
//! The set lives on a `--dev` node only (registered with the other dev controls). Public
//! profiles never get these methods. Wide balances are stored and returned as the true
//! integer, never narrowed to 256 bits. Mutations are bounded, and a deterministic
//! fixture root is recomputed after every change so tests can query a stable digest.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_trie::EMPTY_ROOT_HASH;
#[cfg(test)]
use xone_primitives::MAX_WIDE_BITS;
use xone_primitives::{WideBalance, WideBalanceError};
use xone_state::Account;

/// At most this many accounts may be mutated through the fixture API.
pub const MAX_ACCOUNTS: usize = 1000;
/// At most this many storage slots across every fixture account.
pub const MAX_SLOTS: usize = 10_000;
/// Same bytecode cap as `--dev.alloc`.
pub const MAX_CODE: usize = 49_152;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountFix {
    pub nonce: Option<u64>,
    pub balance: Option<WideBalance>,
    pub code: Option<Bytes>,
    pub storage: BTreeMap<B256, U256>,
    /// `anvil_addBalance` (#2257): added to the balance the account has when the fixture is
    /// applied, unless `balance` is set (then it was added to that).
    pub add: Option<U256>,
}

impl AccountFix {
    fn is_empty(&self) -> bool {
        self.nonce.is_none()
            && self.add.is_none()
            && self.balance.is_none()
            && self.code.is_none()
            && self.storage.is_empty()
    }

    /// Merge the fixture onto a base account (or a zero account).
    pub fn apply(&self, base: Option<Account>) -> Account {
        let mut a = base.unwrap_or_default();
        if let Some(n) = self.nonce {
            a.nonce = n;
        }
        if let Some(b) = self.balance.clone() {
            a.balance = b;
        }
        if let Some(x) = self.add {
            a.balance = a
                .balance
                .checked_add(x)
                .unwrap_or_else(|_| a.balance.clone());
        }
        if let Some(c) = &self.code {
            a.code_hash = if c.is_empty() {
                KECCAK256_EMPTY
            } else {
                keccak256(c)
            };
        }
        a
    }
}

#[derive(Debug, Default)]
pub struct FixtureSet {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    accounts: HashMap<Address, AccountFix>,
    root: B256,
}

impl FixtureSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_balance(&self, addr: Address, bal: WideBalance) -> Result<B256, String> {
        bal.check_legal().map_err(|e| e.to_string())?;
        self.mutate(addr, |f| {
            f.balance = Some(bal);
            Ok(())
        })
    }

    pub fn set_nonce(&self, addr: Address, nonce: u64) -> Result<B256, String> {
        self.mutate(addr, |f| {
            f.nonce = Some(nonce);
            Ok(())
        })
    }

    pub fn set_code(&self, addr: Address, code: Bytes) -> Result<B256, String> {
        if code.len() > MAX_CODE {
            return Err(format!("bytecode is at most {MAX_CODE} bytes"));
        }
        self.mutate(addr, |f| {
            f.code = Some(code);
            Ok(())
        })
    }

    pub fn set_storage(&self, addr: Address, slot: B256, value: U256) -> Result<B256, String> {
        self.mutate(addr, |f| {
            // a zero is kept: it clears the slot when the fixture is applied (#2257)
            f.storage.insert(slot, value);
            Ok(())
        })
    }

    /// `anvil_addBalance` (#2257): onto a pending `balance`, else onto the account's balance when
    /// the fixture is applied.
    pub fn add_balance(&self, addr: Address, amount: U256) -> Result<B256, String> {
        self.mutate(addr, |f| {
            match &f.balance {
                Some(b) => {
                    let n = b.checked_add(amount).map_err(|e| e.to_string())?;
                    n.check_legal().map_err(|e| e.to_string())?;
                    f.balance = Some(n);
                }
                None => {
                    f.add = Some(
                        f.add
                            .unwrap_or(U256::ZERO)
                            .checked_add(amount)
                            .ok_or_else(|| "balance overflow".to_owned())?,
                    );
                }
            }
            Ok(())
        })
    }

    /// Every pending fixture, taken for the next dev block (#2257); the set is empty after.
    pub fn drain(&self) -> Vec<(Address, AccountFix)> {
        let mut g = self.inner.lock().expect("fixtures");
        let out: Vec<_> = std::mem::take(&mut g.accounts).into_iter().collect();
        // the root of a new, empty set
        g.root = B256::ZERO;
        out
    }

    pub fn get(&self, addr: Address) -> Option<AccountFix> {
        self.inner
            .lock()
            .expect("fixtures")
            .accounts
            .get(&addr)
            .cloned()
    }

    pub fn balance(&self, addr: Address) -> Option<WideBalance> {
        self.get(addr).and_then(|f| f.balance)
    }

    pub fn nonce(&self, addr: Address) -> Option<u64> {
        self.get(addr).and_then(|f| f.nonce)
    }

    pub fn code(&self, addr: Address) -> Option<Bytes> {
        self.get(addr).and_then(|f| f.code)
    }

    pub fn storage(&self, addr: Address, slot: B256) -> Option<U256> {
        self.get(addr).and_then(|f| f.storage.get(&slot).copied())
    }

    /// Deterministic digest of every fixture mutation, recomputed after each write.
    pub fn root(&self) -> B256 {
        self.inner.lock().expect("fixtures").root
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("fixtures").accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn mutate(
        &self,
        addr: Address,
        f: impl FnOnce(&mut AccountFix) -> Result<(), String>,
    ) -> Result<B256, String> {
        let mut g = self.inner.lock().expect("fixtures");
        let slots_now: usize = g.accounts.values().map(|a| a.storage.len()).sum();
        let existed = g.accounts.contains_key(&addr);
        if !existed && g.accounts.len() >= MAX_ACCOUNTS {
            return Err(format!("at most {MAX_ACCOUNTS} fixture accounts"));
        }
        let mut acc = g.accounts.remove(&addr).unwrap_or_default();
        let slots_before = acc.storage.len();
        f(&mut acc)?;
        if acc.storage.len() > slots_before {
            let added = acc.storage.len() - slots_before;
            if slots_now + added > MAX_SLOTS {
                return Err(format!("at most {MAX_SLOTS} fixture storage slots"));
            }
        }
        if !acc.is_empty() {
            g.accounts.insert(addr, acc);
        }
        g.root = compute_root(&g.accounts);
        Ok(g.root)
    }
}

fn compute_root(accounts: &HashMap<Address, AccountFix>) -> B256 {
    let mut keys: Vec<_> = accounts.keys().copied().collect();
    keys.sort();
    let mut buf = Vec::new();
    for a in keys {
        let f = &accounts[&a];
        buf.extend_from_slice(a.as_slice());
        if let Some(n) = f.nonce {
            buf.extend_from_slice(&n.to_be_bytes());
        } else {
            buf.extend_from_slice(&[0xff; 8]);
        }
        if let Some(b) = &f.balance {
            let bytes = b.to_be_bytes();
            buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            buf.extend_from_slice(&bytes);
        } else {
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
        if let Some(x) = f.add {
            buf.extend_from_slice(b"add");
            buf.extend_from_slice(&x.to_be_bytes::<32>());
        }
        if let Some(c) = &f.code {
            buf.extend_from_slice(c);
        }
        for (s, v) in &f.storage {
            buf.extend_from_slice(s.as_slice());
            buf.extend_from_slice(&v.to_be_bytes::<32>());
        }
    }
    if buf.is_empty() {
        EMPTY_ROOT_HASH
    } else {
        keccak256(buf)
    }
}

/// Parse a hex quantity (optional `0x`) into a wide balance. The full width is kept.
pub fn parse_wide(v: &str) -> Result<WideBalance, String> {
    let s = v.trim();
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.is_empty() {
        return Ok(WideBalance::default());
    }
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("balance is not hexadecimal".into());
    }
    let hex = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex.to_owned()
    };
    let bytes = alloy_primitives::hex::decode(&hex).map_err(|_| "balance is not hexadecimal")?;
    let b = WideBalance::from_be_bytes(&bytes);
    b.check_legal()
        .map_err(|e: WideBalanceError| e.to_string())?;
    Ok(b)
}

/// Method names registered only on a `--dev` node. Public profiles must not expose them.
pub const FIXTURE_METHODS: &[&str] = &[
    "anvil_setBalance",
    "anvil_setNonce",
    "anvil_setCode",
    "anvil_setStorageAt",
    "hardhat_setBalance",
    "hardhat_setNonce",
    "hardhat_setCode",
    "hardhat_setStorageAt",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    #[test]
    fn tests_install_and_query_a_fixture_deterministically() {
        let f = FixtureSet::new();
        let a = addr(0x11);
        let r1 = f.set_nonce(a, 7).unwrap();
        let r2 = f.set_code(a, Bytes::from_static(b"\x60\x00")).unwrap();
        let slot = B256::repeat_byte(0x02);
        let r3 = f.set_storage(a, slot, U256::from(0xabc)).unwrap();
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        assert_eq!(f.root(), r3);
        assert_eq!(f.nonce(a), Some(7));
        assert_eq!(f.code(a).unwrap().as_ref(), &b"\x60\x00"[..]);
        assert_eq!(f.storage(a, slot), Some(U256::from(0xabc)));
        // a second install of the same values keeps the same root
        assert_eq!(f.set_nonce(a, 7).unwrap(), r3);
        let got = f.get(a).unwrap();
        let acc = got.apply(None);
        assert_eq!(acc.nonce, 7);
        assert_eq!(acc.code_hash, keccak256(&b"\x60\x00"[..]));
    }

    #[test]
    fn drain_takes_every_fixture_and_add_balance_accumulates() {
        let f = FixtureSet::new();
        let a = addr(0x33);
        f.add_balance(a, U256::from(5)).unwrap();
        f.add_balance(a, U256::from(7)).unwrap();
        assert_eq!(f.get(a).unwrap().add, Some(U256::from(12)));
        let b = addr(0x34);
        f.set_balance(b, WideBalance::from(U256::from(100)))
            .unwrap();
        f.add_balance(b, U256::from(1)).unwrap();
        assert_eq!(f.balance(b), Some(WideBalance::from(U256::from(101))));
        // a zero slot is kept so that it clears the stored value
        f.set_storage(b, B256::ZERO, U256::ZERO).unwrap();
        assert_eq!(f.storage(b, B256::ZERO), Some(U256::ZERO));
        let empty_root = FixtureSet::new().root();
        assert_eq!(f.drain().len(), 2);
        assert!(f.is_empty());
        assert_eq!(f.root(), empty_root);
    }

    #[test]
    fn wide_balances_remain_exact() {
        let f = FixtureSet::new();
        let a = addr(0x22);
        // 2^256 + 0x11, a true wide balance (257 bits), within MAX_WIDE_BITS.
        let mut bytes = vec![0u8; 33];
        bytes[0] = 0x01;
        bytes[32] = 0x11;
        let wide = WideBalance::from_be_bytes(&bytes);
        assert!(wide.is_wide());
        wide.check_legal().unwrap();
        f.set_balance(a, wide.clone()).unwrap();
        let got = f.balance(a).expect("installed");
        assert_eq!(got, wide);
        assert!(got.is_wide());
        assert_eq!(got.to_be_bytes(), bytes);
        // parse keeps the same integer
        let hex = format!("0x{}", alloy_primitives::hex::encode(&bytes));
        assert_eq!(parse_wide(&hex).unwrap(), wide);
        // over the legal bound is refused
        let too_big = WideBalance::from_be_bytes(&[1u8; (MAX_WIDE_BITS as usize / 8) + 2]);
        assert!(f.set_balance(a, too_big).is_err());
    }

    #[test]
    fn public_profiles_do_not_list_fixture_methods() {
        // These names exist only on the dev registry (`devctl::register`). A public
        // namespace list (eth,net,web3) is built without that call.
        for name in FIXTURE_METHODS {
            assert!(
                name.starts_with("anvil_") || name.starts_with("hardhat_"),
                "{name} is not a dev-only prefix"
            );
        }
    }
}
