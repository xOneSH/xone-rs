//! Keystore-directory management for `xone account` (geth `accountcmd.go`): the CLI's way to
//! `xone_signer::keystore_dir`, which ADR-010 section 10 lets only `xone-consensus` and `xone-node`
//! depend on. Paths and addresses go in and out; passwords are read here from their files and
//! never leave this module; nothing signs.

use std::path::{Path, PathBuf};

use alloy_primitives::Address;
use xone_signer::{
    keystore_dir::{self, Kdf},
    local_keystore::read_password_file,
    Password,
};

/// An account file of the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub address: Address,
    pub path: PathBuf,
}

impl From<keystore_dir::Account> for Account {
    fn from(a: keystore_dir::Account) -> Self {
        Self {
            address: a.address,
            path: a.path,
        }
    }
}

fn kdf(light: bool) -> Kdf {
    if light {
        Kdf::Light
    } else {
        Kdf::Standard
    }
}

/// Where a password comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// The first line of a file (mode 0600): for automation.
    File(PathBuf),
    /// Typed at the controlling terminal without echo; with `confirm`, typed twice and compared.
    Terminal { confirm: bool },
}

impl PasswordSource {
    /// `--password FILE` when given; otherwise the terminal.
    pub fn from_flag(file: Option<&str>, confirm: bool) -> Self {
        file.map_or(Self::Terminal { confirm }, |f| Self::File(PathBuf::from(f)))
    }
}

fn password(src: &PasswordSource) -> Result<Password, String> {
    match src {
        PasswordSource::File(f) => read_password_file(f, None).map_err(|e| e.to_string()),
        PasswordSource::Terminal { confirm } => {
            let p = tty::read("Password: ")?;
            if *confirm {
                let again = tty::read("Repeat password: ")?;
                if *again != *p {
                    return Err("the two passwords differ; nothing written".into());
                }
            }
            Ok(Password::new(p.to_vec()))
        }
    }
}

/// Hidden password entry on the controlling terminal, with `stty` (no unsafe code). The terminal
/// is put in no-echo, non-canonical, no-signal mode so that Ctrl-C and Ctrl-D arrive as bytes and
/// cancel cleanly, and its previous mode is restored before returning, also on error.
mod tty {
    use std::{
        fs::{File, OpenOptions},
        io::{IsTerminal as _, Read as _, Write as _},
        process::{Command, Stdio},
    };

    /// A byte buffer cleared on drop.
    pub struct Secret(Vec<u8>);

    impl std::ops::Deref for Secret {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.0
        }
    }

    impl Drop for Secret {
        fn drop(&mut self) {
            self.0.fill(0);
            std::hint::black_box(&self.0);
        }
    }

    fn stty(tty: &File, args: &[&str]) -> Result<String, String> {
        let o = Command::new("stty")
            .args(args)
            .stdin(Stdio::from(tty.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("stty: {e}"))?;
        if !o.status.success() {
            return Err(
                "stty failed: cannot hide input on this terminal; use --password FILE".into(),
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
    }

    pub fn read(prompt: &str) -> Result<Secret, String> {
        if !std::io::stdin().is_terminal() {
            return Err("no --password file and the input is not a terminal: pass --password FILE (mode 0600)".into());
        }
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| format!("/dev/tty: {e}; use --password FILE"))?;
        let saved = stty(&tty, &["-g"])?;
        stty(
            &tty,
            &["-echo", "-icanon", "-isig", "min", "1", "time", "0"],
        )?;
        let res = (|| {
            tty.write_all(prompt.as_bytes())
                .map_err(|e| e.to_string())?;
            tty.flush().map_err(|e| e.to_string())?;
            let mut buf = Secret(Vec::with_capacity(256));
            let mut b = [0u8; 1];
            loop {
                if tty.read(&mut b).map_err(|e| e.to_string())? == 0 {
                    return Err("terminal closed; nothing written".to_owned());
                }
                match b[0] {
                    b'\r' | b'\n' => return Ok(buf),
                    0x03 => return Err("cancelled; nothing written".to_owned()),
                    0x04 if buf.0.is_empty() => return Err("cancelled; nothing written".to_owned()),
                    0x7f | 0x08 => {
                        buf.0.pop();
                    }
                    c if buf.0.len() < 1024 => buf.0.push(c),
                    _ => return Err("password longer than 1024 bytes".to_owned()),
                }
            }
        })();
        let restored = stty(&tty, &[&saved]);
        let _ = tty.write_all(b"\n");
        restored?;
        res
    }
}

/// `account list`: the accounts of `dir` by path; nothing is decrypted.
pub fn list(dir: &Path) -> Result<Vec<Account>, String> {
    keystore_dir::list(dir)
        .map(|v| v.into_iter().map(Account::from).collect())
        .map_err(|e| e.to_string())
}

/// `account new`: a new key, encrypted with the password of `password_file`.
pub fn create(dir: &Path, password_file: &PasswordSource, light: bool) -> Result<Account, String> {
    keystore_dir::create(dir, &password(password_file)?, kdf(light))
        .map(Account::from)
        .map_err(|e| e.to_string())
}

/// `account import <keyfile>`: a hex private key file (mode 0600).
pub fn import(
    dir: &Path,
    keyfile: &Path,
    password_file: &PasswordSource,
    light: bool,
) -> Result<Account, String> {
    keystore_dir::import(dir, keyfile, &password(password_file)?, kdf(light), None)
        .map(Account::from)
        .map_err(|e| e.to_string())
}

/// `account update <address>`: re-encrypt with the new password.
pub fn update(
    dir: &Path,
    address: Address,
    password_file: &PasswordSource,
    new_password_file: &PasswordSource,
    light: bool,
) -> Result<Account, String> {
    keystore_dir::update(
        dir,
        address,
        &password(password_file)?,
        &password(new_password_file)?,
        kdf(light),
    )
    .map(Account::from)
    .map_err(|e| e.to_string())
}

/// The address field a keystore file claims, without decrypting.
fn claimed_address(json: &[u8]) -> Option<Address> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let a = v.get("address")?.as_str()?;
    a.strip_prefix("0x").unwrap_or(a).parse().ok()
}

/// `account verify-backup`: decrypts the keystore file `file` in memory with the
/// password of `password_file` and returns the address of the key. Fails when the password is
/// wrong, when the file's own `address` field disagrees with the key, or when the key is not
/// `expect`. Nothing is written: no keystore file, no safety record, no transaction.
pub fn verify_backup(
    file: &Path,
    password_file: &PasswordSource,
    expect: Option<Address>,
) -> Result<Address, String> {
    let json = read_keystore(file)?;
    verify_bytes(file, &json, password_file, expect)
}

/// A keystore file read once through one handle: a regular file of at most 64 KiB.
fn read_keystore(file: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    const MAX: u64 = 64 * 1024;
    let bad = || {
        format!(
            "{}: not a keystore file (a regular file up to 64 KiB)",
            file.display()
        )
    };
    // checked before the open too, so a FIFO or device is refused without blocking on it
    let pre = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if !pre.is_file() || pre.len() > MAX {
        return Err(bad());
    }
    let f = std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if !meta.is_file() || meta.len() > MAX {
        return Err(bad());
    }
    let mut raw = Vec::new();
    f.take(MAX + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if u64::try_from(raw.len()).map_or(true, |n| n > MAX) {
        return Err(bad());
    }
    Ok(raw)
}

/// [`verify_backup`] on bytes already read, so a caller can install exactly what was checked.
/// `file` names the source in messages only.
fn verify_bytes(
    file: &Path,
    json: &[u8],
    password_file: &PasswordSource,
    expect: Option<Address>,
) -> Result<Address, String> {
    let signer = xone_signer::local_keystore::decrypt(json, &password(password_file)?)
        .map_err(|e| format!("{}: cannot unlock: {e}", file.display()))?;
    let got = signer.address();
    drop(signer);
    if let Some(c) = claimed_address(json) {
        if c != got {
            return Err(format!(
                "{}: the file says {} but the key is {}",
                file.display(),
                c.to_checksum(None),
                got.to_checksum(None)
            ));
        }
    }
    if let Some(e) = expect {
        if e != got {
            return Err(format!(
                "{}: the key is {}, not the expected {}",
                file.display(),
                got.to_checksum(None),
                e.to_checksum(None)
            ));
        }
    }
    Ok(got)
}

/// `account import-keystore`: copies an existing encrypted V3 keystore file into `dir`
/// byte for byte, after checking that it unlocks with the password of `password_file` and that
/// its address field matches the key (no raw key is ever written or needed). Refuses an address
/// `dir` already holds. The copy is written as a hidden temporary file with mode 0600, synced,
/// and renamed to the geth file name, so a failure leaves `dir` unchanged.
pub fn import_keystore(
    dir: &Path,
    file: &Path,
    password_file: &PasswordSource,
) -> Result<Account, String> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    // one read; the bytes checked are the bytes installed
    let raw = read_keystore(file)?;
    let address = verify_bytes(file, &raw, password_file, None)?;
    if list(dir)?.iter().any(|a| a.address == address) {
        return Err(format!(
            "{} is already in {}; nothing imported",
            address.to_checksum(None),
            dir.display()
        ));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let path = dir.join(keystore_dir::file_name(
        address,
        now.as_secs(),
        now.subsec_nanos(),
    ));
    let tmp = dir.join(format!(".import-{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&raw)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(Account { address, path })
}

/// An unsigned transaction as `eth_signTransaction` takes it.
#[cfg(feature = "ledger")]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnsignedTx {
    from: Option<Address>,
    to: Option<Address>,
    nonce: alloy_primitives::U256,
    gas: alloy_primitives::U256,
    gas_price: Option<alloy_primitives::U256>,
    max_fee_per_gas: Option<alloy_primitives::U256>,
    max_priority_fee_per_gas: Option<alloy_primitives::U256>,
    #[serde(default)]
    value: alloy_primitives::U256,
    #[serde(alias = "input", default)]
    data: alloy_primitives::Bytes,
    chain_id: alloy_primitives::U256,
    access_list: Option<Vec<serde_json::Value>>,
}

/// The RLP list of `fields`.
#[cfg(feature = "ledger")]
fn rlp_list(fields: &[&dyn alloy_rlp::Encodable]) -> Vec<u8> {
    let mut body = Vec::new();
    for f in fields {
        f.encode(&mut body);
    }
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    out
}

/// Sign the JSON transaction `json` on the device at `path` and return the raw signed
/// transaction (ready for `eth_sendRawTransaction`) and its hash. The recovered signer must
/// equal the device address (and `from`, when given); otherwise nothing is returned.
///
/// Signing payloads, as the Ledger app-ethereum doc/ethapp.adoc "SIGN ETH TRANSACTION" takes
/// them (the app parses the RLP itself): legacy is the EIP-155 list `[nonce, gasprice,
/// gaslimit, to, value, data, chainid, 0, 0]`; EIP-1559 is `0x02 || rlp([chainid, nonce,
/// maxpriorityfee, maxfee, gaslimit, to, value, data, accesslist])`. The signed forms replace
/// `chainid, 0, 0` by `v, r, s` (legacy) or append `yparity, r, s` (EIP-1559).
#[cfg(feature = "ledger")]
pub fn ledger_sign_with<T: xone_signer::ledger::Transport>(
    ledger: &mut xone_signer::ledger::Ledger<T>,
    path: &[u32],
    json: &str,
) -> Result<(Vec<u8>, alloy_primitives::B256), String> {
    use alloy_primitives::{keccak256, TxKind, U256};
    let t: UnsignedTx = serde_json::from_str(json).map_err(|e| format!("transaction: {e}"))?;
    if t.access_list.is_some_and(|a| !a.is_empty()) {
        return Err("transaction: a non-empty accessList is not supported".into());
    }
    let n128 =
        |v: U256, w: &str| u128::try_from(v).map_err(|_| format!("transaction: {w} too large"));
    let n64 =
        |v: U256, w: &str| u64::try_from(v).map_err(|_| format!("transaction: {w} too large"));
    let chain = n64(t.chain_id, "chainId")?;
    let (nonce, gas) = (n64(t.nonce, "nonce")?, n64(t.gas, "gas")?);
    let to = t.to.map_or(TxKind::Create, TxKind::Call);
    let (value, data) = (t.value, &t.data);
    let legacy = match (t.gas_price, t.max_fee_per_gas, t.max_priority_fee_per_gas) {
        (Some(_), None, None) => true,
        (None, Some(_), Some(_)) => false,
        _ => {
            return Err("transaction: give gasPrice (legacy) or maxFeePerGas with \
                        maxPriorityFeePerGas (EIP-1559)"
                .into())
        }
    };
    let fee = n128(t.max_fee_per_gas.or(t.gas_price).unwrap_or_default(), "fee")?;
    let tip = n128(
        t.max_priority_fee_per_gas.unwrap_or_default(),
        "priority fee",
    )?;
    let dev = ledger.address(path, false).map_err(|e| e.to_string())?;
    if t.from.is_some_and(|f| f != dev) {
        return Err(format!("transaction from is not the device address {dev}"));
    }
    let (payload, legacy_chain) = if legacy {
        let p = rlp_list(&[&nonce, &fee, &gas, &to, &value, data, &chain, &0u8, &0u8]);
        (p, Some(chain))
    } else {
        let mut p = vec![2u8];
        p.extend(rlp_list(&[
            &chain,
            &nonce,
            &tip,
            &fee,
            &gas,
            &to,
            &value,
            data,
            &Vec::<Address>::new(),
        ]));
        (p, None)
    };
    let sig = ledger
        .sign_transaction(path, &payload, legacy_chain)
        .map_err(|e| e.to_string())?;
    let (r, s) = (U256::from_be_bytes(sig.r.0), U256::from_be_bytes(sig.s.0));
    let raw = if legacy {
        let v = chain * 2 + 35 + u64::from(sig.parity);
        rlp_list(&[&nonce, &fee, &gas, &to, &value, data, &v, &r, &s])
    } else {
        let mut p = vec![2u8];
        p.extend(rlp_list(&[
            &chain,
            &nonce,
            &tip,
            &fee,
            &gas,
            &to,
            &value,
            data,
            &Vec::<Address>::new(),
            &sig.parity,
            &r,
            &s,
        ]));
        p
    };
    // The node's own decoder recovers the signer (and checks chain id and low s).
    let signer = xone_executor::tx::decode(&raw, chain)
        .map_err(|e| format!("signed transaction does not decode: {e:?}"))?
        .from;
    if signer != dev {
        return Err(format!(
            "signature recovers {signer}, not the device address {dev}: not printing"
        ));
    }
    Ok((raw.clone(), keccak256(&raw)))
}

/// Address of the Ledger account at `path` (`m/44'/60'/0'/0/N`), shown for confirmation on the
/// device. Needs the `ledger` feature and a Linux hidraw device.
pub fn ledger_address(path: &str) -> Result<Address, String> {
    #[cfg(feature = "ledger")]
    {
        use xone_signer::{
            ledger::{parse_path, Ledger},
            ledger_hid::HidTransport,
        };
        let path = parse_path(path).map_err(|e| e.to_string())?;
        let t = HidTransport::open().map_err(|e| e.to_string())?;
        Ledger::new(t)
            .address(&path, true)
            .map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "ledger"))]
    {
        let _ = path;
        Err("this build has no Ledger support: rebuild with --features ledger".into())
    }
}

/// Sign a JSON transaction on the Ledger at `path`; see [`ledger_sign_with`].
pub fn ledger_sign(path: &str, json: &str) -> Result<(Vec<u8>, alloy_primitives::B256), String> {
    #[cfg(feature = "ledger")]
    {
        use xone_signer::{
            ledger::{parse_path, Ledger},
            ledger_hid::HidTransport,
        };
        let path = parse_path(path).map_err(|e| e.to_string())?;
        let t = HidTransport::open().map_err(|e| e.to_string())?;
        ledger_sign_with(&mut Ledger::new(t), &path, json)
    }
    #[cfg(not(feature = "ledger"))]
    {
        let _ = (path, json);
        Err("this build has no Ledger support: rebuild with --features ledger".into())
    }
}

#[cfg(all(test, feature = "ledger"))]
mod ledger_sign_tests;
