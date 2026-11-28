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

/// Where a password comes from (#622).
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

/// `account verify-backup` (#625): decrypts the keystore file `file` in memory with the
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

/// [`verify_backup`] on bytes already read, so a caller can install exactly what was checked
/// (GAP-1340). `file` names the source in messages only.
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

/// `account import-keystore` (#624): copies an existing encrypted V3 keystore file into `dir`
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
    // GAP-1340: one read; the bytes checked are the bytes installed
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
