//! `xone account new | import | list | update` (geth `cmd/geth/accountcmd.go`) over
//! `xone_node::keystore` (ADR-010 section 10: the CLI does not depend on `xone-signer`). Passwords are read from files (first line, mode 0600); nothing
//! secret is printed.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use std::os::unix::fs::OpenOptionsExt;

use alloy_primitives::{Address, B256};
use clap::ArgMatches;
use xone_consensus::v2::interchange;
use xone_consensus::v2::safety::{Intent, Kind, SafetyRecord};
use xone_db::safety::SafetyStore;
use xone_node::datadir;
use xone_node::keystore;
use xone_node::services::safety_file::{self, FileSafety};

use super::fail;

fn keydir(m: &ArgMatches) -> PathBuf {
    if let Some(d) = m.get_one::<String>("keydir") {
        return PathBuf::from(d);
    }
    let datadir = m
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    datadir.join("keystore")
}

fn datadir(m: &ArgMatches) -> PathBuf {
    m.get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
}

fn parse_address(raw: &str) -> Result<Address, String> {
    let hex = raw
        .strip_prefix("xdc")
        .or_else(|| raw.strip_prefix("XDC"))
        .map_or_else(|| raw.to_owned(), |h| format!("0x{h}"));
    hex.parse().map_err(|_| format!("{raw}: not an address"))
}

/// `account roles`: which identity is which, and which configured file is missing. Reads
/// the node key only to derive its public id; decrypts nothing and prints no secret.
fn roles(s: &ArgMatches) -> Result<(String, bool), String> {
    use std::fmt::Write as _;
    let (dd, kd) = (datadir(s), keydir(s));
    let mut out = String::new();
    let mut missing = false;
    let nk = dd.join("nodekey");
    let _ = match xone_node::p2p::read_key(&nk) {
        Ok(k) => {
            let url = xone_node::p2p::enode_url(&k, std::net::Ipv4Addr::LOCALHOST.into(), 0, 0);
            let id = url
                .trim_start_matches("enode://")
                .split('@')
                .next()
                .unwrap_or_default()
                .to_owned();
            writeln!(out, "p2p node identity: {} (node id {id}); this is the peer id in enode URLs, not an account", nk.display())
        }
        Err(_) if !nk.exists() => writeln!(
            out,
            "p2p node identity: {} missing; the node creates it on first start",
            nk.display()
        ),
        Err(e) => {
            missing = true;
            writeln!(out, "p2p node identity: unreadable ({e})")
        }
    };
    // a keystore that cannot be read is an error, not "no keystore file" for the validator
    let all = keystore::list(&kd)?;
    match s.get_one::<String>("etherbase") {
        None => {
            let _ = writeln!(
                out,
                "validator address: not configured (a follower; --miner.etherbase is unset)"
            );
        }
        Some(raw) => {
            let a = parse_address(raw)?;
            match all.iter().find(|x| x.address == a) {
                Some(x) => {
                    let _ = writeln!(out, "validator address: {} keystore file {} (signs blocks; not the p2p identity)", a.to_checksum(None), x.path.display());
                }
                None => {
                    missing = true;
                    let _ = writeln!(
                        out,
                        "validator address: {} MISSING: no keystore file for it in {}",
                        a.to_checksum(None),
                        kd.display()
                    );
                }
            }
        }
    }
    let _ = writeln!(
        out,
        "keystore: {} with {} account(s){}",
        kd.display(),
        all.len(),
        all.iter()
            .map(|x| format!(" {}", x.address.to_checksum(None)))
            .collect::<String>()
    );
    if let Some(p) = s.get_one::<String>("password") {
        let _ = match std::fs::metadata(p) {
            Ok(m) => {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = m.permissions().mode() & 0o777;
                if mode & 0o077 == 0 {
                    writeln!(out, "password file: {p} present (mode {mode:o})")
                } else {
                    missing = true;
                    writeln!(
                        out,
                        "password file: {p} present but mode {mode:o}; chmod 600 {p}"
                    )
                }
            }
            Err(_) => {
                missing = true;
                writeln!(out, "password file: {p} MISSING")
            }
        };
    }
    Ok((out, missing))
}

const MANIFEST: &str = "MANIFEST.json";

fn digest(b: &[u8]) -> String {
    alloy_primitives::hex::encode(alloy_primitives::keccak256(b))
}

/// A keystore file is exported only if it is a V3 file with an encrypted `crypto` section and no
/// plaintext key field.
fn encrypted_only(raw: &[u8]) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_slice(raw).map_err(|e| format!("not JSON: {e}"))?;
    let c = v
        .get("crypto")
        .or_else(|| v.get("Crypto"))
        .ok_or("no crypto section")?;
    if c.get("ciphertext")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        return Err("no ciphertext".into());
    }
    if ["privateKey", "private_key", "privatekey", "secret"]
        .iter()
        .any(|k| v.get(k).is_some())
    {
        return Err("holds a plaintext key field".into());
    }
    Ok(())
}

/// `account export`: encrypted keystore files plus a manifest; the keystore is only read.
fn export(s: &ArgMatches) -> Result<String, String> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let out = PathBuf::from(s.get_one::<String>("out").map_or("", String::as_str));
    if out.exists()
        && std::fs::read_dir(&out)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err(format!(
            "{} is not empty; choose a new directory",
            out.display()
        ));
    }
    let want: Vec<Address> = s
        .get_many::<String>("address")
        .map(|v| v.map(|a| parse_address(a)).collect::<Result<_, _>>())
        .transpose()?
        .unwrap_or_default();
    let all = keystore::list(&keydir(s))?;
    let sel: Vec<_> = all
        .iter()
        .filter(|a| want.is_empty() || want.contains(&a.address))
        .collect();
    if let Some(m) = want.iter().find(|w| !all.iter().any(|a| a.address == **w)) {
        return Err(format!(
            "{} is not in {}",
            m.to_checksum(None),
            keydir(s).display()
        ));
    }
    if sel.is_empty() {
        return Err(format!("no accounts in {}", keydir(s).display()));
    }
    // read and check everything before writing anything
    let mut files = vec![];
    for a in &sel {
        let raw = std::fs::read(&a.path).map_err(|e| format!("{}: {e}", a.path.display()))?;
        encrypted_only(&raw).map_err(|e| format!("{}: refused: {e}", a.path.display()))?;
        let name = a
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("bad file name")?
            .to_owned();
        files.push((a.address, name, raw));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&out)
        .map_err(|e| e.to_string())?;
    let mut list = vec![];
    for (addr, name, raw) in &files {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(out.join(name))
            .map_err(|e| format!("{name}: {e}"))?;
        f.write_all(raw)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{name}: {e}"))?;
        list.push(serde_json::json!({"address": addr.to_checksum(None), "file": name, "keccak256": digest(raw)}));
    }
    let m = serde_json::json!({
        "version": 1,
        "kind": "xone-keystore-export",
        "accounts": list,
        "restore": "xone account verify-export <dir>; then copy the listed files into <datadir>/keystore (mode 600). Passwords and the signer safety record are not in this backup: keep the password separately, and never restore an old safety record over a newer one.",
    });
    let text = serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?;
    std::fs::write(out.join(MANIFEST), text + "\n").map_err(|e| e.to_string())?;
    Ok(format!(
        "exported {} encrypted keystore file(s) to {} with {MANIFEST}; no password or safety record included\n",
        files.len(),
        out.display()
    ))
}

/// `account verify-export`: every manifest file present and unchanged.
fn verify_export(s: &ArgMatches) -> Result<(String, bool), String> {
    let dir = PathBuf::from(s.get_one::<String>("dir").map_or("", String::as_str));
    let (_manifest, out, bad) = verify_export_dir(&dir)?;
    Ok((out, bad))
}

/// `account delete`: remove one keystore file after a verified export backup, only when
/// production is stopped. Dry-run unless `--apply`. The signer safety record is never touched.
fn delete(s: &ArgMatches) -> Result<String, String> {
    let apply = s.get_flag("apply");
    let raw = s
        .get_one::<String>("address")
        .ok_or_else(|| "an exact --address is required".to_string())?;
    let address = parse_address(raw)?;
    let backup = PathBuf::from(
        s.get_one::<String>("backup")
            .ok_or_else(|| "--backup is required".to_string())?,
    );
    let dd = datadir(s);
    refuse_active_production(&dd)?;
    let all = keystore::list(&keydir(s))?;
    let hits: Vec<_> = all.iter().filter(|a| a.address == address).collect();
    if hits.is_empty() {
        return Err(format!(
            "{} is not in {}",
            address.to_checksum(None),
            keydir(s).display()
        ));
    }
    if hits.len() != 1 {
        return Err(format!(
            "{} has {} keystore files; refuse to choose one",
            address.to_checksum(None),
            hits.len()
        ));
    }
    let acct = hits[0];
    if !acct.path.is_file() {
        return Err(format!("{} is not a regular file", acct.path.display()));
    }
    let (manifest, report, bad) = verify_export_dir(&backup)?;
    if bad {
        return Err(format!(
            "backup failed verification:
{report}"
        ));
    }
    let accounts = manifest
        .get("accounts")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{MANIFEST}: no accounts"))?;
    let entry = accounts
        .iter()
        .find(|a| {
            a.get("address")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| parse_address(s).ok())
                == Some(address)
        })
        .ok_or_else(|| {
            format!(
                "{} is not in the backup manifest; export this account first",
                address.to_checksum(None)
            )
        })?;
    let want = entry
        .get("keccak256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{MANIFEST}: missing digest"))?;
    let raw = std::fs::read(&acct.path).map_err(|e| format!("{}: {e}", acct.path.display()))?;
    encrypted_only(&raw).map_err(|e| format!("{}: {e}", acct.path.display()))?;
    if digest(&raw) != want {
        return Err(format!(
            "{} does not match the verified backup; export a fresh backup first",
            acct.path.display()
        ));
    }
    let safety = dd.join("xone").join("safety");
    let plan = format!(
        "remove {} ({})
backup {} verified
safety history {} is left unchanged
",
        acct.path.display(),
        address.to_checksum(None),
        backup.display(),
        safety.display()
    );
    if !apply {
        return Ok(format!(
            "dry-run: {plan}pass --apply to remove the key file
"
        ));
    }
    std::fs::remove_file(&acct.path).map_err(|e| format!("{}: {e}", acct.path.display()))?;
    Ok(format!(
        "removed {} ({}); safety history at {} is unchanged
",
        acct.path.display(),
        address.to_checksum(None),
        safety.display()
    ))
}

/// Refuse to delete a key while a node still holds the datadir or signer safety lock.
fn refuse_active_production(datadir: &Path) -> Result<(), String> {
    use std::fs::OpenOptions;
    let paths = [
        (datadir.join("LOCK"), "datadir"),
        (
            datadir.join("xone").join("safety").join("safety.rec"),
            "signer safety record",
        ),
    ];
    for (path, label) in &paths {
        if !path.is_file() {
            continue;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "refuse to delete: the {label} is held by a running node; stop production first"
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("{}: {e}", path.display()));
            }
        }
    }
    Ok(())
}

fn verify_export_dir(dir: &Path) -> Result<(serde_json::Value, String, bool), String> {
    let path = dir.join(MANIFEST);
    let raw = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("{MANIFEST}: {e}"))?;
    if m["version"] != 1 || m["kind"] != "xone-keystore-export" {
        return Err(format!("{MANIFEST}: not a keystore export"));
    }
    let mut out = String::new();
    let mut bad = false;
    let accounts = m
        .get("accounts")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{MANIFEST}: no accounts"))?;
    for a in accounts {
        let file = a["file"].as_str().unwrap_or("");
        let want = a["keccak256"].as_str().unwrap_or("");
        if file.is_empty() || file.contains('/') {
            return Err(format!("{MANIFEST}: bad file entry"));
        }
        let line = match std::fs::read(dir.join(file)) {
            Ok(b) if digest(&b) == want => {
                format!("ok      {} {file}\n", a["address"].as_str().unwrap_or(""))
            }
            Ok(_) => {
                bad = true;
                format!("CHANGED {file}\n")
            }
            Err(_) => {
                bad = true;
                format!("MISSING {file}\n")
            }
        };
        out.push_str(&line);
    }
    Ok((m, out, bad))
}

fn genesis_of(dd: &Path) -> Result<B256, String> {
    let marker = datadir::marker(dd).map_err(|e| e.to_string())?;
    marker
        .genesis_hash
        .parse()
        .map_err(|e| format!("chain marker genesis hash: {e}"))
}

fn optional_address(s: &ArgMatches) -> Result<Option<Address>, String> {
    s.get_one::<String>("address")
        .map(|a| parse_address(a))
        .transpose()
}

fn load_record(dir: &Path, must_exist: bool) -> Result<(FileSafety, Option<SafetyRecord>), String> {
    if must_exist && !dir.join("safety.rec").exists() {
        return Err(format!("no signer safety record at {}", dir.display()));
    }
    let mut store = FileSafety::open(dir).map_err(|e| {
        format!(
            "{e}: could not open the signer safety record at {} (stop the node if it is running)",
            dir.display()
        )
    })?;
    let loaded = store.load().map_err(|e| e.to_string())?;
    let rec = match loaded {
        None => None,
        Some(l) => Some(SafetyRecord::decode(&l.record).map_err(|e| e.to_string())?),
    };
    Ok((store, rec))
}

/// `xone account safety-export <file>`: the XDC interchange document, no secrets.
fn safety_export(s: &ArgMatches) -> Result<String, String> {
    let dd = datadir(s);
    let genesis = genesis_of(&dd)?;
    let want = optional_address(s)?;
    let file = PathBuf::from(s.get_one::<String>("file").map_or("", String::as_str));
    let dir = safety_file::dir(&dd);
    let (_store, rec) = load_record(&dir, true)?;
    let rec = rec.ok_or_else(|| format!("no signer safety record at {}", dir.display()))?;
    if let Some(w) = want {
        if rec.identity != w {
            return Err(format!(
                "safety record identity {} does not match --address {}",
                rec.identity, w
            ));
        }
    }
    let json = interchange::export(genesis, &rec)
        .to_json()
        .map_err(|e| e.to_string())?;
    if let Some(parent) = file.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    opts.open(&file)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(json.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()
        })
        .map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(format!(
        "wrote XDC slashing-protection interchange (xdc-1) for {} at {} to {}\n",
        rec.identity,
        genesis,
        file.display()
    ))
}

/// `xone account safety-import <file>`: monotonic import, never weakens existing history.
fn safety_import(s: &ArgMatches) -> Result<String, String> {
    let dd = datadir(s);
    let genesis = genesis_of(&dd)?;
    let want = optional_address(s)?;
    let file = PathBuf::from(s.get_one::<String>("file").map_or("", String::as_str));
    let raw = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let doc = interchange::parse(&raw).map_err(|e| e.to_string())?;
    let dir = safety_file::dir(&dd);
    let must_exist = dir.join("safety.rec").exists();
    let (mut store, existing) = load_record(&dir, false)?;
    let rec =
        interchange::import(genesis, existing.as_ref(), &doc, want).map_err(|e| e.to_string())?;
    let unchanged = existing.as_ref() == Some(&rec);
    if unchanged {
        return Ok(format!(
            "interchange already matches the local safety record for {} at {}\n",
            rec.identity, genesis
        ));
    }
    store
        .persist_intent(
            &Intent::new(Kind::Vote, 0, B256::ZERO).to_bytes(),
            &rec.encode(),
        )
        .map_err(|e| e.to_string())?;
    let _ = must_exist;
    Ok(format!(
        "imported XDC slashing-protection interchange (xdc-1) for {} at {}\n",
        rec.identity, genesis
    ))
}

/// The message of `--msg` or `--msgfile`.
fn message(s: &ArgMatches) -> Result<Vec<u8>, String> {
    match (s.get_one::<String>("msg"), s.get_one::<String>("msgfile")) {
        (Some(m), None) => Ok(m.clone().into_bytes()),
        (None, Some(f)) => std::fs::read(f).map_err(|e| format!("{f}: {e}")),
        _ => Err("give exactly one of --msg and --msgfile".into()),
    }
}

/// `account sign-message`: address and signature of the message, text or `--json`.
fn sign_message(s: &ArgMatches) -> Result<String, String> {
    let file = s.get_one::<String>("keystore").map_or("", String::as_str);
    let msg = message(s)?;
    let (a, sig) = keystore::sign_message(Path::new(file), &password(s, "password", false), &msg)?;
    let (a, sig) = (
        a.to_checksum(None),
        alloy_primitives::hex::encode_prefixed(sig),
    );
    Ok(if s.get_flag("json") {
        format!("{}\n", serde_json::json!({"address": a, "signature": sig}))
    } else {
        format!("Address:   {a}\nSignature: {sig}\n")
    })
}

/// `account verify-message`: `(output, mismatch)`; a mismatch exits 1.
fn verify_message(s: &ArgMatches) -> Result<(String, bool), String> {
    let a = parse_address(s.get_one::<String>("address").map_or("", String::as_str))?;
    let raw = s.get_one::<String>("signature").map_or("", String::as_str);
    let sig = alloy_primitives::hex::decode(raw).map_err(|_| "signature: not hex".to_string())?;
    let ok = keystore::verify_message(a, &sig, &message(s)?)?;
    let word = if ok { "valid" } else { "invalid" };
    Ok((format!("{word}\n"), !ok))
}

fn light(m: &ArgMatches) -> bool {
    m.get_flag("lightkdf")
}

/// The password source of flag `key`: its file, or the terminal; `confirm` asks twice.
fn password(m: &ArgMatches, key: &str, confirm: bool) -> keystore::PasswordSource {
    keystore::PasswordSource::from_flag(m.get_one::<String>(key).map(String::as_str), confirm)
}

pub fn account(m: &ArgMatches) -> ExitCode {
    if let Some(("verify-export", s)) = m.subcommand() {
        return match verify_export(s) {
            Ok((out, bad)) => {
                print!("{out}");
                ExitCode::from(u8::from(bad))
            }
            Err(e) => fail(e),
        };
    }
    if let Some(("verify-message", s)) = m.subcommand() {
        return match verify_message(s) {
            Ok((out, bad)) => {
                print!("{out}");
                ExitCode::from(u8::from(bad))
            }
            Err(e) => fail(e),
        };
    }
    if let Some(("ledger-address", s)) = m.subcommand() {
        let path = s.get_one::<String>("path").map_or("", String::as_str);
        return match keystore::ledger_address(path) {
            Ok(a) => {
                println!("{}", a.to_checksum(None));
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if let Some(("ledger-sign", s)) = m.subcommand() {
        let path = s.get_one::<String>("path").map_or("", String::as_str);
        let src = s.get_one::<String>("tx").map_or("", String::as_str);
        let json = if src == "-" {
            std::io::read_to_string(std::io::stdin())
        } else {
            std::fs::read_to_string(src)
        };
        return match json
            .map_err(|e| format!("{src}: {e}"))
            .and_then(|j| keystore::ledger_sign(path, &j))
        {
            Ok((raw, hash)) => {
                println!("raw: 0x{}", alloy_primitives::hex::encode(raw));
                println!("hash: {hash}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if let Some(("verify-backup", s)) = m.subcommand() {
        let file = PathBuf::from(s.get_one::<String>("file").map_or("", String::as_str));
        let expect = match s
            .get_one::<String>("address")
            .map(|a| parse_address(a))
            .transpose()
        {
            Ok(e) => e,
            Err(e) => return fail(e),
        };
        return match keystore::verify_backup(&file, &password(s, "password", false), expect) {
            Ok(a) => {
                println!(
                    "ok: {} unlocks; address {}; nothing written",
                    file.display(),
                    a.to_checksum(None)
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if let Some(("roles", s)) = m.subcommand() {
        return match roles(s) {
            Ok((out, missing)) => {
                print!("{out}");
                if missing {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(e) => fail(e),
        };
    }
    let run = || -> Result<String, String> {
        match m.subcommand() {
            Some(("list", s)) => {
                let all = keystore::list(&keydir(s))?;
                Ok(all
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        format!(
                            "Account #{i}: {{{}}} keystore://{}\n",
                            alloy_primitives::hex::encode(a.address),
                            a.path.display()
                        )
                    })
                    .collect())
            }
            Some(("export", s)) => export(s),
            Some(("sign-message", s)) => sign_message(s),
            Some(("new", s)) => {
                let a = keystore::create(&keydir(s), &password(s, "password", true), light(s))?;
                Ok(format!(
                    "\nYour new key was generated\n\n\
Public address of the key:   {}\n\
Path of the secret key file: {}\n\n\
- You can share your public address with anyone. Others need it to interact with you.\n\
- You must NEVER share the secret key with anyone! The key controls access to your funds!\n\
- You must BACKUP your key file! Without the key, it's impossible to access account funds!\n\
- You must REMEMBER your password! Without the password, it's impossible to decrypt the key!\n\n",
                    a.address.to_checksum(None),
                    a.path.display()
                ))
            }
            Some(("import", s)) => {
                let kf = s.get_one::<String>("keyfile").map_or("", String::as_str);
                let a = keystore::import(
                    &keydir(s),
                    Path::new(kf),
                    &password(s, "password", true),
                    light(s),
                )?;
                Ok(format!(
                    "Address: {{{}}}\n",
                    alloy_primitives::hex::encode(a.address)
                ))
            }
            Some(("import-keystore", s)) => {
                let f = s.get_one::<String>("file").map_or("", String::as_str);
                let a = keystore::import_keystore(
                    &keydir(s),
                    Path::new(f),
                    &password(s, "password", false),
                )?;
                Ok(format!(
                    "imported {} unchanged as {}\n",
                    a.address.to_checksum(None),
                    a.path.display()
                ))
            }
            Some(("delete", s)) => delete(s),
            Some(("safety-export", s)) => safety_export(s),
            Some(("safety-import", s)) => safety_import(s),
            Some(("update", s)) => {
                let raw = s.get_one::<String>("address").map_or("", String::as_str);
                let address = parse_address(raw)?;
                keystore::update(
                    &keydir(s),
                    address,
                    &password(s, "password", false),
                    &password(s, "new-password", true),
                    light(s),
                )?;
                Ok(String::new())
            }
            _ => Err("account: a subcommand is required".into()),
        }
    };
    match run() {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}
