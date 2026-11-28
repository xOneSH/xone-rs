//! `perm_*` node-permissioning methods (Besu `perm_getNodesAllowlist` and siblings, issue #199)
//! and the account allowlist (`perm_getAccountsAllowlist` and siblings, #2240).
//! Admin-class: served only where the `perm` namespace is enabled (IPC by default, never on
//! public HTTP unless `--http.api` names `perm`).

use crate::server::{Cost, Registry};
use crate::types::RpcError;
use serde_json::{json, Value};

fn nodes(p: &crate::types::Params<'_>) -> Result<Vec<String>, RpcError> {
    match p.opt(0) {
        Some(Value::Array(a)) => a
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str().map(str::to_owned).ok_or_else(|| {
                    RpcError::invalid_params(format!("invalid argument 0[{i}]: expected string"))
                })
            })
            .collect(),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        None => Err(RpcError::invalid_params(
            "missing value for required argument 0",
        )),
        Some(_) => Err(RpcError::invalid_params(
            "invalid argument 0: expected array of enode URLs",
        )),
    }
}

pub fn register(r: &mut Registry) {
    r.add("perm_getNodesAllowlist", Cost::C0, |c, _| {
        Ok(json!(c.be.net.nodes_allowlist()?))
    });
    r.add("perm_addNodesToAllowlist", Cost::C0, |c, p| {
        Ok(json!(c.be.net.add_nodes_to_allowlist(&nodes(p)?)?))
    });
    r.add("perm_removeNodesFromAllowlist", Cost::C0, |c, p| {
        Ok(json!(c.be.net.remove_nodes_from_allowlist(&nodes(p)?)?))
    });
    register_accounts(r);
}

fn accounts(p: &crate::types::Params<'_>) -> Result<Vec<String>, RpcError> {
    let bad = || RpcError::invalid_params("Invalid account params");
    p.opt(0)
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(bad))
        .collect()
}

/// Besu `ALLOWLIST_RELOAD_ERROR`.
const RELOAD_ERROR: &str = "Error reloading permissions file. Please use perm_getAccountsAllowlist and perm_getNodesAllowlist to review the current state of the allowlists";

/// #2240: the account allowlist of `--permissions.accounts`, enforced at pool admission only. A
/// change answers `"Success"`, as Besu does; without the flag each method answers Besu's
/// "not enabled" error.
fn register_accounts(r: &mut Registry) {
    r.add("perm_getAccountsAllowlist", Cost::C0, |c, _| {
        c.be.pool
            .perm_accounts()
            .map(|l| json!(l))
            .map_err(RpcError::server)
    });
    r.add("perm_addAccountsToAllowlist", Cost::C0, |c, p| {
        let l = accounts(p)?;
        c.be.pool.perm_add(&l).map_err(RpcError::server)?;
        Ok(json!("Success"))
    });
    r.add("perm_removeAccountsFromAllowlist", Cost::C0, |c, p| {
        let l = accounts(p)?;
        c.be.pool.perm_remove(&l).map_err(RpcError::server)?;
        Ok(json!("Success"))
    });
    // Besu reloads both lists; neither enabled is its PERMISSIONING_NOT_ENABLED.
    r.add("perm_reloadPermissionsFromFile", Cost::C0, |c, _| {
        let (acc, nodes) = (c.be.pool.perm_reload(), c.be.net.reload_nodes_allowlist());
        if acc.is_none() && nodes.is_none() {
            return Err(RpcError::server(
                "Node/Account allowlist has not been enabled",
            ));
        }
        if let Some(Err(e)) = acc {
            return Err(RpcError::server(e));
        }
        if let Some(Err(_)) = nodes {
            return Err(RpcError::server(RELOAD_ERROR));
        }
        Ok(json!("Success"))
    });
}
