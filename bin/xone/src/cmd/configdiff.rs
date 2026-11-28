//! `xone config-diff` (#636): what a config edit changes, before it is saved.
//!
//! Both files are read as typed [`Config`]s, so equivalent TOML (other order, spacing, quoting,
//! a default spelled out) gives no change. The new file is validated; each changed setting is
//! listed with its old and new value (secrets redacted as `dumpconfig` does) and what applying it
//! takes. The node has no live reload, so every change needs a restart; some need more. With
//! `--save` a valid new config replaces the old file atomically (written beside it, synced, then
//! renamed); a refused one leaves the old file as it was.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::ArgMatches;
use serde_json::Value;
use xone_node::Config;

use super::fail;

/// One changed setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Dotted path in the config file.
    pub key: String,
    /// Redacted values; `None` when the setting is absent on that side.
    pub before: Option<String>,
    pub after: Option<String>,
    pub impact: &'static str,
}

fn flatten(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, x, out);
            }
        }
        Value::Null => {}
        other => {
            out.insert(prefix.to_owned(), other.to_string());
        }
    }
}

fn rows(c: &Config) -> Result<BTreeMap<String, String>, String> {
    let v = serde_json::to_value(c).map_err(|e| e.to_string())?;
    let mut m = BTreeMap::new();
    flatten("", &v, &mut m);
    Ok(m)
}

/// What applying a change of `key` takes.
pub fn impact(key: &str) -> &'static str {
    let top = key.split('.').next().unwrap_or(key);
    match top {
        "profile" | "network_id" | "override_genesis" | "chainspec" => {
            "restart; another chain: the existing datadir is refused, use a new --datadir"
        }
        "datadir" | "datadir_ancient" => "restart; the node opens other data (nothing is moved)",
        "mining" => "restart; block production and the signer change",
        "http" | "ws" | "authrpc" | "ipc" => "restart; RPC clients reconnect",
        _ => "restart",
    }
}

/// The changes from `old` to `new`, by key.
pub fn diff(old: &Config, new: &Config) -> Result<Vec<Change>, String> {
    let (raw_a, raw_b) = (rows(old)?, rows(new)?);
    let (red_a, red_b) = (rows(&old.redacted())?, rows(&new.redacted())?);
    let mut keys: Vec<&String> = raw_a.keys().chain(raw_b.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for k in keys {
        if raw_a.get(k) == raw_b.get(k) {
            continue;
        }
        let (mut before, mut after) = (red_a.get(k).cloned(), red_b.get(k).cloned());
        // a secret changed behind the same redaction: say so without showing it
        if before == after {
            before = before.map(|_| "\"<redacted>\"".to_owned());
            after = after.map(|_| "\"<redacted, changed>\"".to_owned());
        }
        out.push(Change {
            key: k.clone(),
            before,
            after,
            impact: impact(k),
        });
    }
    Ok(out)
}

/// Writes `text` to `path` atomically: a temporary file in the same directory, synced, renamed
/// over `path`.
pub fn save_atomic(path: &Path, text: &str) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| format!("{}: not a file path", path.display()))?;
    let tmp = dir.join(format!(".{}.xone-tmp", name.to_string_lossy()));
    let r = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok::<_, std::io::Error>(())
    })();
    r.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

pub fn config_diff(m: &ArgMatches) -> ExitCode {
    let to = PathBuf::from(m.get_one::<String>("to").expect("required"));
    let from = m.get_one::<String>("from").map(PathBuf::from);
    let new_text = match fs::read_to_string(&to) {
        Ok(t) => t,
        Err(e) => return fail(format!("config-diff: {}: {e}", to.display())),
    };
    let new = Config::from_toml(&new_text).and_then(|c| c.validate().map(|()| c));
    let old = match &from {
        Some(p) if p.exists() => match Config::from_file(p) {
            Ok(c) => c,
            Err(e) => return fail(format!("config-diff: {}: {e}", p.display())),
        },
        _ => Config::default(),
    };
    let new = match new {
        Ok(c) => c,
        Err(e) => {
            println!("invalid  {}: {e}", to.display());
            println!("nothing saved; the old config is unchanged");
            return ExitCode::from(2);
        }
    };
    let changes = match diff(&old, &new) {
        Ok(c) => c,
        Err(e) => return fail(format!("config-diff: {e}")),
    };
    if m.get_flag("json") {
        let v: Vec<Value> = changes
            .iter()
            .map(|c| serde_json::json!({"key": c.key, "before": c.before, "after": c.after, "impact": c.impact}))
            .collect();
        println!("{}", serde_json::json!({"valid": true, "changes": v}));
    } else if changes.is_empty() {
        println!("no change");
    } else {
        for c in &changes {
            println!(
                "{}: {} -> {}  ({})",
                c.key,
                c.before.as_deref().unwrap_or("(unset)"),
                c.after.as_deref().unwrap_or("(unset)"),
                c.impact
            );
        }
    }
    if m.get_flag("save") {
        let Some(target) = from else {
            return fail("config-diff: --save needs --from, the file to replace");
        };
        if changes.is_empty() {
            return ExitCode::SUCCESS;
        }
        if let Err(e) = save_atomic(&target, &new_text) {
            return fail(format!("config-diff: {e}"));
        }
        println!("saved {}; restart the node to apply", target.display());
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_toml_is_no_change_and_secrets_stay_hidden() {
        let a = Config::from_toml("[http]\nenabled = true\nport = 8545\n").unwrap();
        let b = Config::from_toml("[http]\nport   = 8545\nenabled=true\n").unwrap();
        assert_eq!(diff(&a, &b).unwrap(), vec![]);
        let mut c = a.clone();
        c.http.port = 9545;
        let d = diff(&a, &c).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].key, "http.port");
        assert_eq!(
            (d[0].before.as_deref(), d[0].after.as_deref()),
            (Some("8545"), Some("9545"))
        );
        assert!(d[0].impact.contains("RPC"));
        let mut s1 = a.clone();
        s1.ethstats = Some("node:first-secret@stats.example:3000".into());
        let mut s2 = a.clone();
        s2.ethstats = Some("node:second-secret@stats.example:3000".into());
        let d = diff(&s1, &s2).unwrap();
        assert_eq!(d.len(), 1);
        let shown = format!("{:?}", d);
        assert!(
            !shown.contains("first-secret") && !shown.contains("second-secret"),
            "{shown}"
        );
        assert!(shown.contains("changed"));
    }

    #[test]
    fn save_replaces_the_file_atomically() {
        let dir = std::env::temp_dir().join(format!("xone-cfgdiff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("xone.toml");
        fs::write(&p, "old").unwrap();
        save_atomic(&p, "new").unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "new");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temporary left");
        let _ = fs::remove_dir_all(&dir);
    }
}
