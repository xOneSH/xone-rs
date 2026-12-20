//! `admin_*` subset (geth `node/api.go` `adminAPI`): `nodeInfo`, `peers`, `addPeer`,
//! `addTrustedPeer`, `removePeer`, `removeTrustedPeer`; the operator bans (reth
//! `admin_banPeer`/`admin_unbanPeer`): `banPeer`, `unbanPeer`, `bannedPeers`. Bans are by node id,
//! refuse the node in and out whatever its address or marks, do not change its reputation score,
//! hold at most 4096 ids and last until the node restarts (a `--peers-denylist` file is read
//! again at start; `--peers-denylist.persist` writes runtime bans back to that file). And `txPoolGeneration` (how many
//! transactions the pool has admitted) and `clearTxPool([generation])`, which removes the pool
//! transactions admitted up to that generation (all held now without one) and returns
//! `{generation, removed}`; and `removePendingTransaction(hash)`, which drops one held
//! transaction and returns whether the pool had it; and `logging`, a read-only view of the active global and per-module log levels; and it fills `nodeInfo`/`peers` from the bound sockets and sessions and adds `rpcEndpoints` for the live HTTP and WebSocket URLs (secrets redacted); and `setGasFloor` updates the producer gas-floor target and returns the effective value; and `setGasCeil` updates the producer gas ceiling the same way; and `setMinTip` updates the pool minimum tip for future admission, optionally revalidating already held transactions; and `quit` (nimbus-eth1) starts the clean stop of SIGTERM after its reply, only over IPC or a JWT-authenticated endpoint, and refuses while a producer is in its signing window unless forced; and `miner_start` / `miner_stop` pause and resume block production (served only with the admin namespace, using the already validated signer). Like every admin method they are served only where the admin
//! namespace is enabled (authenticated or local transports).

use crate::{
    json::{addr, h256, q},
    server::{Cost, Registry},
};
use serde_json::{json, Value};

/// The `admin_nodeInfo` object (geth shape), also the element of `erigon_nodeInfo`. `enr` is
/// there once discovery runs; Kurtosis reads `.result.enr`.
pub(crate) fn node_info_json(n: &crate::api::NodeInfo) -> Value {
    let mut v = json!({
        "id": n.id, "name": n.name, "enode": n.enode, "ip": n.ip, "listenAddr": n.listen_addr,
        "ports": {"discovery": n.discovery_port, "listener": n.listener_port},
        "protocols": {"eth": {"network": q(n.network), "genesis": h256(n.genesis), "head": h256(n.head)}},
    });
    if !n.enr.is_empty() {
        v["enr"] = json!(n.enr);
    }
    v
}

pub fn register(r: &mut Registry) {
    crate::ops_compat::register_admin(r);
    crate::admin_ops::register(r);
    // an operator clears the local pool, up to a generation it read before
    r.add("admin_txPoolGeneration", Cost::C0, |c, _| {
        c.be.pool
            .generation()
            .map(|g| json!(q(g)))
            .ok_or_else(|| crate::types::RpcError::server("not served by this node"))
    });
    r.add("admin_clearTxPool", Cost::C1, |c, p| {
        let upto = match p.opt(0) {
            None | Some(Value::Null) => None,
            Some(_) => Some(crate::types::parse_quantity(p.str(0)?)?),
        };
        let (generation, removed) =
            c.be.pool
                .clear(upto)
                .map_err(crate::types::RpcError::server)?;
        Ok(json!({"generation": q(generation), "removed": removed}))
    });
    r.add("admin_removePendingTransaction", Cost::C1, |c, p| {
        let hash = p.hash(0)?;
        Ok(Value::Bool(
            c.be.pool
                .remove_pending(hash)
                .map_err(crate::types::RpcError::server)?,
        ))
    });
    r.add("admin_nodeInfo", Cost::C0, |c, _| {
        Ok(node_info_json(&c.be.net.node_info()))
    });
    r.add("admin_peers", Cost::C1, |c, _| {
        Ok(Value::Array(
            c.be.net
                .peers()
                .into_iter()
                .map(|p| {
                    let mut protocols = serde_json::Map::new();
                    if p.eth_version > 0 {
                        protocols.insert("eth".into(), json!({"version": p.eth_version}));
                    }
                    if p.snap_version > 0 {
                        protocols.insert("snap".into(), json!({"version": p.snap_version}));
                    }
                    let mut network = json!({
                        "remoteAddress": p.remote,
                        "inbound": p.inbound,
                        "trusted": p.trusted,
                        "static": p.r#static,
                    });
                    if let Some(asn) = p.asn {
                        network["asn"] = json!(asn);
                    }
                    let enr_client = p
                        .enr_client
                        .map(|(name, version)| json!({"name": name, "version": version}));
                    json!({
                        "id": p.id, "name": p.name, "enode": p.enode, "caps": p.caps,
                        "network": network,
                        "protocols": protocols,
                        "enrClient": enr_client,
                    })
                })
                .collect(),
        ))
    });
    r.add("admin_rpcEndpoints", Cost::C0, |c, _| {
        let (http, ws) = c.be.net.rpc_endpoints();
        Ok(json!({
            "http": http.map(redact_url),
            "ws": ws.map(redact_url),
        }))
    });
    // geth `adminAPI.Datadir`
    r.add("admin_setGasFloor", Cost::C0, |c, p| {
        let floor = crate::types::parse_quantity(p.str(0)?)?;
        Ok(q(c.be.net.set_gas_floor(floor)?))
    });
    r.add("admin_setGasCeil", Cost::C0, |c, p| {
        let ceil = crate::types::parse_quantity(p.str(0)?)?;
        Ok(q(c.be.net.set_gas_ceil(ceil)?))
    });
    r.add("admin_setMinTip", Cost::C1, |c, p| {
        let tip = crate::types::parse_quantity(p.str(0)?)?;
        let revalidate = p.bool_or(1, false)?;
        Ok(q(c
            .be
            .pool
            .set_min_tip(tip, revalidate)
            .map_err(crate::types::RpcError::server)?))
    });
    r.add("admin_listValidatorKeys", Cost::C1, |c, _| {
        Ok(Value::Array(
            c.be.net
                .list_validator_keys()?
                .into_iter()
                .map(key_json)
                .collect(),
        ))
    });
    r.add("admin_importValidatorKey", Cost::C2, |c, p| {
        Ok(key_json(
            c.be.net.import_validator_key(p.str(0)?, p.str(1)?)?,
        ))
    });
    r.add("admin_disableValidatorKey", Cost::C1, |c, p| {
        Ok(key_json(c.be.net.disable_validator_key(p.address(0)?)?))
    });
    r.add("admin_enableValidatorKey", Cost::C1, |c, p| {
        // params[1]: optional force, enable without a safety record of this key (logged)
        Ok(key_json(c.be.net.enable_validator_key(
            p.address(0)?,
            p.bool_or(1, false)?,
        )?))
    });
    r.add("admin_rotateValidatorKey", Cost::C2, |c, p| {
        Ok(key_json(
            c.be.net.rotate_validator_key(p.str(0)?, p.str(1)?)?,
        ))
    });
    r.add("miner_start", Cost::C0, |c, _| {
        Ok(Value::Bool(c.be.net.miner_start()?))
    });
    r.add("miner_stop", Cost::C0, |c, _| {
        Ok(Value::Bool(c.be.net.miner_stop()?))
    });
    r.add("admin_startNetwork", Cost::C0, |c, _| {
        Ok(Value::Bool(c.be.net.start_network()?))
    });
    r.add("admin_stopNetwork", Cost::C0, |c, _| {
        Ok(Value::Bool(c.be.net.stop_network()?))
    });
    r.add("admin_dropNonReservedPeers", Cost::C1, |c, _| {
        Ok(crate::json::q(c.be.net.drop_non_reserved()?))
    });
    r.add("admin_acceptNonReservedPeers", Cost::C0, |c, _| {
        Ok(Value::Bool(c.be.net.accept_non_reserved()?))
    });
    // nimbus-eth1 `admin_quit`: the clean stop of SIGTERM. Beyond the admin namespace gate, only
    // the local IPC socket or a JWT-authenticated HTTP/WS caller (the ACL has already passed it).
    r.add("admin_quit", Cost::C0, |c, p| {
        let authenticated = crate::policy::current_principal().is_some();
        if c.transport != "ipc" && !authenticated {
            return Err(crate::types::RpcError::new(
                -32601,
                "method admin_quit is not allowed: IPC or a JWT-authenticated endpoint only",
            ));
        }
        let force = p.bool_or(0, false)?;
        let caller = crate::api::QuitCaller {
            transport: c.transport,
            authenticated,
            client: crate::server::current_client(),
        };
        Ok(json!(c.be.net.quit(force, &caller)?))
    });
    r.add("admin_chainStatus", Cost::C0, |c, _| {
        let s = c.be.chain.chain_status();
        let gaps = s
            .gaps
            .into_iter()
            .map(|(from, to)| json!({"from": q(from), "to": q(to)}))
            .collect::<Vec<_>>();
        Ok(json!({
            "firstRetained": q(s.first_retained),
            "latest": q(s.latest),
            "pivot": q(s.pivot),
            "gaps": gaps,
        }))
    });
    r.add("admin_logging", Cost::C0, |c, _| {
        const MAX: usize = 256;
        let (verbosity, mut modules) = c.be.net.log_levels()?;
        modules.truncate(MAX);
        let modules = modules
            .into_iter()
            .map(|(t, v)| (t, serde_json::Value::from(v)))
            .collect::<serde_json::Map<_, _>>();
        Ok(json!({"verbosity": verbosity, "modules": modules}))
    });
    r.add("xone_setSigner", Cost::C2, |c, p| {
        if c.transport != "ipc" {
            return Err(crate::types::RpcError::server(
                "xone_setSigner is only served over IPC",
            ));
        }
        let source = p.str(0)?;
        let pw = match p.opt(1) {
            None | Some(Value::Null) => None,
            Some(_) => Some(p.str(1)?),
        };
        let handover = match p.opt(2) {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                crate::types::RpcError::invalid_params("handover must be a number of seconds")
            })?),
        };
        let sw = c.be.net.set_signer(source, pw, handover)?;
        Ok(json!({
            "active": sw.active,
            "signer": sw.signer.map(addr),
            "previousSigner": sw.previous_signer.map(addr),
            "quietWindow": sw.quiet_window,
        }))
    });
    r.add("xone_clearSigner", Cost::C2, |c, _| {
        if c.transport != "ipc" {
            return Err(crate::types::RpcError::server(
                "xone_clearSigner is only served over IPC",
            ));
        }
        let sw = c.be.net.clear_signer()?;
        Ok(json!({
            "active": sw.active,
            "signer": sw.signer.map(addr),
            "previousSigner": sw.previous_signer.map(addr),
            "quietWindow": sw.quiet_window,
        }))
    });
    r.add("xone_restartWindow", Cost::C0, |c, _| {
        let w = c.be.net.restart_window()?;
        Ok(json!({
            "pid": w.pid,
            "validator": w.validator,
            "signer": w.signer.map(addr),
            "headNumber": w.head_number,
            "currentRound": w.current_round,
            "nextOwnTurn": w.next_own_turn,
            "nextOwnTurnSeconds": w.next_own_turn_seconds,
            "nextEpochSwitch": w.next_epoch_switch,
            "nextEpochSwitchSeconds": w.next_epoch_switch_seconds,
            "idleSeconds": w.idle_seconds,
        }))
    });
    r.add("admin_datadir", Cost::C0, |c, _| {
        Ok(json!(c.be.net.datadir()?))
    });
    r.add("admin_addPeer", Cost::C0, |c, p| peer(c, p, false, true));
    r.add("admin_addTrustedPeer", Cost::C0, |c, p| {
        peer(c, p, true, true)
    });
    r.add("admin_removePeer", Cost::C0, |c, p| {
        peer(c, p, false, false)
    });
    r.add("admin_removeTrustedPeer", Cost::C0, |c, p| {
        peer(c, p, true, false)
    });
    r.add("admin_banPeer", Cost::C0, |c, p| {
        Ok(json!(c.be.net.ban_peer(p.str(0)?)?))
    });
    r.add("admin_setMaxPeers", Cost::C0, |c, p| {
        let n = match p.opt(0) {
            Some(serde_json::Value::Number(n)) => n.as_u64(),
            Some(serde_json::Value::String(s)) => Some(crate::types::parse_quantity(s)?),
            _ => None,
        }
        .ok_or_else(|| crate::types::RpcError::invalid_params("expected the peer cap"))?;
        Ok(json!(c.be.net.set_max_peers(n)?))
    });
    r.add("admin_getMaxPeers", Cost::C0, |c, _| {
        Ok(json!(c.be.net.max_peers()?))
    });
    r.add("admin_unbanPeer", Cost::C0, |c, p| {
        Ok(json!(c.be.net.unban_peer(p.str(0)?)?))
    });
    r.add("admin_bannedPeers", Cost::C0, |c, _| {
        Ok(json!(c.be.net.banned_peers()))
    });
    r.add("admin_startHTTP", Cost::C0, |c, p| {
        Ok(json!(c.be.net.start_http(
            opt_str(p, 0)?,
            opt_port(p, 1)?,
            opt_str(p, 2)?,
            opt_str(p, 3)?,
            opt_str(p, 4)?,
        )?))
    });
    r.add("admin_stopHTTP", Cost::C0, |c, _| {
        Ok(json!(c.be.net.stop_http()?))
    });
    // geth's older names of startHTTP/stopHTTP, still registered there
    r.add("admin_startRPC", Cost::C0, |c, p| {
        Ok(json!(c.be.net.start_http(
            opt_str(p, 0)?,
            opt_port(p, 1)?,
            opt_str(p, 2)?,
            opt_str(p, 3)?,
            opt_str(p, 4)?,
        )?))
    });
    r.add("admin_stopRPC", Cost::C0, |c, _| {
        Ok(json!(c.be.net.stop_http()?))
    });
    r.add("admin_startWS", Cost::C0, |c, p| {
        Ok(json!(c.be.net.start_ws(
            opt_str(p, 0)?,
            opt_port(p, 1)?,
            opt_str(p, 2)?,
            opt_str(p, 3)?,
        )?))
    });
    r.add("admin_stopWS", Cost::C0, |c, _| {
        Ok(json!(c.be.net.stop_ws()?))
    });
    r.add("admin_exportChain", Cost::C1, export_chain);
    r.add("admin_importChain", Cost::C2, |c, p| {
        Ok(json!(c.be.net.import_chain(p.str(0)?)?))
    });
    r.add("admin_syncDiagnostics", Cost::C0, sync_diagnostics);
    r.add("admin_peerDiagnostics", Cost::C0, sync_diagnostics);
}

/// Structured peer and synchronization diagnostics.
fn sync_diagnostics(c: &crate::server::Ctx, _: &crate::types::Params) -> crate::types::R {
    use crate::json::{h256, q};
    let (number, hash) = c.be.chain.head();
    let sync = match c.be.chain.syncing() {
        Some((start, current, highest)) => json!({
            "syncing": true,
            "startingBlock": q(start),
            "currentBlock": q(current),
            "highestBlock": q(highest),
        }),
        None => json!({ "syncing": false }),
    };
    let peers: Vec<Value> =
        c.be.net
            .peers()
            .into_iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "name": p.name,
                    "enode": p.enode,
                    "caps": p.caps,
                    "ethVersion": q(p.eth_version),
                    "network": {
                        "remoteAddress": p.remote,
                        "inbound": p.inbound,
                        "trusted": p.trusted,
                    },
                })
            })
            .collect();
    Ok(json!({
        "client": c.be.net.client_version(),
        "networkId": q(c.be.net.network_id()),
        "listening": c.be.net.listening(),
        "peerCount": c.be.net.peer_count(),
        "head": { "number": q(number), "hash": h256(hash) },
        "finalized": c.be.chain.finalized().map(q),
        "sync": sync,
        "banned": c.be.net.banned_peers(),
        "peers": peers,
    }))
}

fn peer(
    c: &crate::server::Ctx,
    p: &crate::types::Params,
    trusted: bool,
    add: bool,
) -> crate::types::R {
    let enode = p.str(0)?;
    let ok = if add {
        c.be.net.add_peer(enode, trusted)?
    } else {
        c.be.net.remove_peer(enode, trusted)?
    };
    if ok {
        c.be.net
            .emit_peer_event(if add { "add" } else { "drop" }, enode);
    }
    Ok(json!(ok))
}

fn opt_str(p: &crate::types::Params, i: usize) -> Result<Option<String>, crate::types::RpcError> {
    match p.opt(i) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) if s.is_empty() => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(crate::types::RpcError::invalid_params(format!(
            "invalid argument {i}: expected string"
        ))),
    }
}

fn opt_port(p: &crate::types::Params, i: usize) -> Result<Option<u16>, crate::types::RpcError> {
    match p.opt(i) {
        None => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| crate::types::RpcError::invalid_params("invalid port")),
        Some(serde_json::Value::String(s)) => crate::types::parse_quantity(s)
            .and_then(|n| {
                u16::try_from(n).map_err(|_| crate::types::RpcError::invalid_params("invalid port"))
            })
            .map(Some),
        Some(_) => Err(crate::types::RpcError::invalid_params("invalid port")),
    }
}

fn export_chain(c: &crate::server::Ctx, p: &crate::types::Params) -> crate::types::R {
    let path = p.str(0)?;
    let first = match p.opt(1) {
        None => None,
        Some(_) => Some(p.number_or_latest(1)?),
    };
    let last = match p.opt(2) {
        None => None,
        Some(_) => Some(p.number_or_latest(2)?),
    };
    Ok(json!(c.be.net.export_chain(path, first, last)?))
}

/// Drop userinfo from a URL so a password or JWT never appears in admin output.
pub(crate) fn redact_url(s: String) -> String {
    let Some((scheme, rest)) = s.split_once("://") else {
        return s;
    };
    if let Some(at) = rest.find('@') {
        return format!("{scheme}://{}", &rest[at + 1..]);
    }
    s
}

fn key_json(k: crate::api::ValidatorKeyInfo) -> Value {
    json!({
        "address": addr(k.address),
        "file": k.file,
        "enabled": k.enabled,
        "hasSafety": k.has_safety,
    })
}
