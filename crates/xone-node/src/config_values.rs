//! The effective config as flat `table.key` values, for Nethermind's `debug_getConfigValue`
//! (opt-in `debug` namespace, #2235).
//!
//! The source is the `dumpconfig` view ([`Config::redacted`]): the ethstats secret, URL user info,
//! the dev mnemonic and seed, and the state-service token are already `<redacted>`. On top of that,
//! any key whose name looks like a secret is served as `<redacted>`.

use crate::config::Config;
use serde_json::Value;
use std::collections::BTreeMap;

const REDACTED: &str = "<redacted>";
/// Key-name parts that mark a secret value.
const SECRET_PARTS: &[&str] = &[
    "secret", "password", "passwd", "token", "mnemonic", "seed", "privkey", "private",
];

fn is_secret(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SECRET_PARTS.iter().any(|p| k.contains(p))
}

fn flatten(prefix: &str, v: toml::Value, out: &mut BTreeMap<String, Value>) {
    match v {
        toml::Value::Table(t) => {
            for (k, v) in t {
                let key = if prefix.is_empty() {
                    k
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, v, out);
            }
        }
        v => {
            let json = if is_secret(prefix) {
                Value::String(REDACTED.into())
            } else {
                serde_json::to_value(v).unwrap_or(Value::Null)
            };
            out.insert(prefix.to_owned(), json);
        }
    }
}

/// Every set config value by its dotted TOML key (`dumpconfig` names), secrets redacted.
pub fn values(cfg: &Config) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    if let Some(t) = cfg
        .redacted()
        .to_toml()
        .ok()
        .and_then(|s| s.parse::<toml::Table>().ok())
    {
        flatten("", toml::Value::Table(t), &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_flat_and_secrets_stay_redacted() {
        let mut c = Config::default();
        c.set("ethstats", "node1:s3cr3t@stats.example:3000")
            .unwrap();
        c.set(
            "dev.mnemonic",
            "test test test test test test test test test test test junk",
        )
        .unwrap();
        let v = values(&c);
        let all = serde_json::to_string(&v).unwrap();
        assert!(!all.contains("s3cr3t"), "{all}");
        assert!(!all.contains("junk"), "{all}");
        assert!(v.keys().any(|k| k.contains('.')), "nested keys are dotted");
        assert!(is_secret("rpc_state_token") && is_secret("dev.seed") && !is_secret("http.port"));
    }
}
