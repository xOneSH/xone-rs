//! `xone profile export|import`: a portable setup profile, moved between hosts without
//! secrets or host paths.
//!
//! A profile is one JSON document, `{"format": "xone-profile", "version": 1, "network",
//! "config", "required"}`: the typed config as TOML with every host path and every secret
//! replaced by a `<required:KEY>` placeholder, and the list of those keys. A path inside the
//! datadir travels as `{datadir}/relative`, resolved against the datadir chosen on import.
//! Importing previews each required key; nothing is written until every one is given with
//! `--set KEY=VALUE`, every given path exists on this host (or `--allow-missing`), and the result
//! validates. Private keys, keystore contents and passwords are never read or written: a
//! keystore or password file is a path the operator binds on the new host.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::ArgMatches;
use serde_json::{json, Value};
use xone_node::Config;

use super::fail;

pub const FORMAT: &str = "xone-profile";
pub const VERSION: u64 = 1;
const DATADIR_REF: &str = "{datadir}/";

fn placeholder(key: &str) -> String {
    format!("<required:{key}>")
}

/// The optional host paths of a config, by profile key.
fn path_slots(c: &mut Config) -> Vec<(&'static str, &mut Option<PathBuf>)> {
    vec![
        ("datadir_ancient", &mut c.datadir_ancient),
        ("override_genesis", &mut c.override_genesis),
        ("chainspec", &mut c.chainspec),
        ("rpc_record", &mut c.rpc_record),
        ("dev.connection_file", &mut c.dev.connection_file),
        ("dev.alloc", &mut c.dev.alloc),
        ("sync.snap_pins", &mut c.sync.snap_pins),
        ("p2p.permissions_nodes", &mut c.p2p.permissions_nodes),
        ("permissions_accounts", &mut c.permissions_accounts),
        ("builder_disallow", &mut c.builder_disallow),
        ("p2p.peers_file", &mut c.p2p.peers_file),
        ("http.jwt_secret", &mut c.http.jwt_secret),
        ("ws.jwt_secret", &mut c.ws.jwt_secret),
        ("authrpc.jwt_secret", &mut c.authrpc.jwt_secret),
        ("ipc.path", &mut c.ipc.path),
        ("mining.password_file", &mut c.mining.password_file),
        ("mining.keystore", &mut c.mining.keystore),
    ]
}

/// The profile of `cfg`.
pub fn export(cfg: &Config) -> Result<Value, String> {
    let mut c = cfg.clone();
    let datadir = c.datadir.clone();
    let mut required = vec![json!({"key": "datadir", "kind": "path"})];
    c.datadir = PathBuf::from(placeholder("datadir"));
    for (key, slot) in path_slots(&mut c) {
        if let Some(p) = slot.as_ref() {
            match p.strip_prefix(&datadir) {
                Ok(rel) if p.is_absolute() && !rel.as_os_str().is_empty() => {
                    *slot = Some(PathBuf::from(format!("{DATADIR_REF}{}", rel.display())));
                }
                _ => {
                    *slot = Some(PathBuf::from(placeholder(key)));
                    required.push(json!({"key": key, "kind": "path"}));
                }
            }
        }
    }
    if c.dev.mnemonic.is_some() {
        c.dev.mnemonic = Some(placeholder("dev.mnemonic"));
        required.push(json!({"key": "dev.mnemonic", "kind": "secret"}));
    }
    if c.ethstats.is_some() {
        c.ethstats = Some(placeholder("ethstats"));
        required.push(json!({"key": "ethstats", "kind": "secret"}));
    }
    if c.sync.snap_gap_rpc.is_some() {
        c.sync.snap_gap_rpc = Some(placeholder("sync.snap_gap_rpc"));
        required.push(json!({"key": "sync.snap_gap_rpc", "kind": "secret"}));
    }
    Ok(json!({
        "format": FORMAT,
        "version": VERSION,
        "network": {"profile": serde_json::to_value(cfg.profile).map_err(|e| e.to_string())?, "networkId": cfg.network_id},
        "config": c.to_toml().map_err(|e| e.to_string())?,
        "required": required,
    }))
}

/// One required key of a profile and how this import resolves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub key: String,
    pub kind: String,
    /// `None`: not given.
    pub value: Option<String>,
    /// A given path that does not exist here.
    pub missing: bool,
}

/// The config of `profile` with `sets` (`KEY=VALUE`) applied, and how each required key was
/// resolved. `Ok((None, ..))` when something is unresolved or missing: nothing must be written.
pub fn import(
    profile: &Value,
    sets: &[(String, String)],
    allow_missing: bool,
) -> Result<(Option<Config>, Vec<Resolution>), String> {
    if profile.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err("not an xone profile".into());
    }
    match profile.get("version").and_then(Value::as_u64) {
        Some(VERSION) => {}
        v => {
            return Err(format!(
                "profile version {v:?}: this xone reads version {VERSION}"
            ))
        }
    }
    let text = profile
        .get("config")
        .and_then(Value::as_str)
        .ok_or("profile without a config")?;
    let mut c = Config::from_toml(text).map_err(|e| e.to_string())?;
    let required: Vec<(String, String)> = profile
        .get("required")
        .and_then(Value::as_array)
        .ok_or("profile without its required keys")?
        .iter()
        .map(|r| {
            (
                r["key"].as_str().unwrap_or_default().to_owned(),
                r["kind"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    for (k, _) in sets {
        if !required.iter().any(|(r, _)| r == k) {
            return Err(format!("--set {k}: not a required key of this profile"));
        }
    }
    let given = |k: &str| sets.iter().find(|(s, _)| s == k).map(|(_, v)| v.clone());
    let mut res = Vec::new();
    for (key, kind) in &required {
        let value = given(key);
        let missing = kind == "path"
            && key != "datadir"
            && value.as_deref().is_some_and(|v| !Path::new(v).exists());
        res.push(Resolution {
            key: key.clone(),
            kind: kind.clone(),
            value,
            missing,
        });
    }
    if res
        .iter()
        .any(|r| r.value.is_none() || (r.missing && !allow_missing))
    {
        return Ok((None, res));
    }
    let datadir = PathBuf::from(given("datadir").unwrap_or_default());
    c.datadir = datadir.clone();
    for (key, slot) in path_slots(&mut c) {
        if let Some(v) = given(key) {
            *slot = Some(PathBuf::from(v));
        } else if let Some(p) = slot.as_ref().and_then(|p| p.to_str()) {
            if let Some(rel) = p.strip_prefix(DATADIR_REF) {
                *slot = Some(datadir.join(rel));
            }
        }
    }
    if let Some(v) = given("dev.mnemonic") {
        c.dev.mnemonic = Some(v);
    }
    if let Some(v) = given("ethstats") {
        c.ethstats = Some(v);
    }
    if let Some(v) = given("sync.snap_gap_rpc") {
        c.sync.snap_gap_rpc = Some(v);
    }
    c.validate().map_err(|e| e.to_string())?;
    Ok((Some(c), res))
}

fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.xone-tmp",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    ));
    let r = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    r.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

pub fn profile(m: &ArgMatches) -> ExitCode {
    match m.subcommand() {
        Some(("export", s)) => {
            let cfg = match Config::from_file(Path::new(
                s.get_one::<String>("config").expect("required"),
            )) {
                Ok(c) => c,
                Err(e) => return fail(format!("profile export: {e}")),
            };
            let out = s.get_one::<String>("out").expect("required");
            match export(&cfg)
                .and_then(|p| serde_json::to_string_pretty(&p).map_err(|e| e.to_string()))
            {
                Ok(t) => match write_atomic(Path::new(out), &(t + "\n")) {
                    Ok(()) => {
                        println!("profile written to {out}; no secret or host path is in it");
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(format!("profile export: {e}")),
                },
                Err(e) => fail(format!("profile export: {e}")),
            }
        }
        Some(("import", s)) => {
            let file = s.get_one::<String>("in").expect("required");
            let p: Value = match fs::read_to_string(file)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
            {
                Ok(v) => v,
                Err(e) => return fail(format!("profile import: {file}: {e}")),
            };
            let mut sets = Vec::new();
            for kv in s.get_many::<String>("set").into_iter().flatten() {
                match kv.split_once('=') {
                    Some((k, v)) => sets.push((k.to_owned(), v.to_owned())),
                    None => return fail(format!("profile import: --set {kv}: expected KEY=VALUE")),
                }
            }
            let out = PathBuf::from(s.get_one::<String>("out").expect("required"));
            let (cfg, res) = match import(&p, &sets, s.get_flag("allow-missing")) {
                Ok(x) => x,
                Err(e) => return fail(format!("profile import: {e}")),
            };
            for r in &res {
                let state = match (&r.value, r.missing) {
                    (None, _) => "UNRESOLVED (give --set)".to_owned(),
                    (Some(_), true) => "MISSING on this host".to_owned(),
                    (Some(v), false) if r.kind == "secret" => {
                        let _ = v;
                        "given (not shown)".to_owned()
                    }
                    (Some(v), false) => v.clone(),
                };
                println!("{:<8} {:<24} {state}", r.kind, r.key);
            }
            let Some(cfg) = cfg else {
                println!("nothing written: resolve the keys above");
                return ExitCode::from(2);
            };
            if out.exists() && !s.get_flag("force") {
                return fail(format!(
                    "profile import: {} exists (--force replaces it)",
                    out.display()
                ));
            }
            match cfg
                .to_toml()
                .map_err(|e| e.to_string())
                .and_then(|t| write_atomic(&out, &t))
            {
                Ok(()) => {
                    println!("config written to {}", out.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("profile import: {e}")),
            }
        }
        _ => fail("profile: a subcommand is required"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_moves_without_secrets_and_needs_explicit_paths() {
        let mut c = Config {
            datadir: "/srv/xone".into(),
            ..Config::default()
        };
        c.mining.keystore = Some("/home/op/keys".into());
        c.mining.password_file = Some("/home/op/pw".into());
        c.authrpc.jwt_secret = Some("/srv/xone/jwt.hex".into());
        c.ethstats = Some("node:hunter2@stats.example:3000".into());
        let p = export(&c).unwrap();
        let text = p.to_string();
        assert!(
            !text.contains("hunter2") && !text.contains("/home/op") && !text.contains("/srv/xone"),
            "{text}"
        );
        // nothing resolved: nothing to write
        let (cfg, res) = import(&p, &[], false).unwrap();
        assert!(cfg.is_none());
        assert_eq!(
            res.iter().filter(|r| r.value.is_none()).count(),
            4,
            "{res:?}"
        );
        let dir = std::env::temp_dir();
        let here = dir.to_string_lossy().to_string();
        let set = |missing: &str| {
            vec![
                ("datadir".to_owned(), "/data/new".to_owned()),
                ("mining.keystore".to_owned(), here.clone()),
                ("mining.password_file".to_owned(), missing.to_owned()),
                ("ethstats".to_owned(), "node:s@h:1".to_owned()),
            ]
        };
        let (cfg, res) = import(&p, &set("/nonexistent/xone-pw"), false).unwrap();
        assert!(cfg.is_none() && res.iter().any(|r| r.missing));
        let (cfg, _) = import(&p, &set(&here), false).unwrap();
        let cfg = cfg.expect("resolved");
        assert_eq!(cfg.datadir, PathBuf::from("/data/new"));
        assert_eq!(
            cfg.authrpc.jwt_secret,
            Some(PathBuf::from("/data/new/jwt.hex"))
        );
        assert!(import(&p, &[("nope".into(), "x".into())], false).is_err());
        let mut v2 = p.clone();
        v2["version"] = json!(2);
        assert!(import(&v2, &[], false).is_err());
    }
}
