//! Who may reach a listener: the `Host` (HTTP virtual hosts) and `Origin` (WebSocket) checks of geth
//! `node/rpcstack.go:443-487` (`virtualHostHandler`) and `rpc/websocket.go:71-127`, `:129-186`
//! (`wsHandshakeValidator`, `ruleAllowsOrigin`). The method allowlist per transport is the registry of
//! the transport's [`crate::server::Rpc`]: a method outside it is `-32601` on that transport.

use crate::server::Registry;
use std::{cell::RefCell, collections::BTreeMap, net::IpAddr, path::Path};

/// Why a request was refused before dispatch (HTTP 403 and a WebSocket handshake 403).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("invalid host specified")]
    InvalidHost,
    #[error("origin not allowed")]
    InvalidOrigin,
    /// A transport with a JWT secret got no token, a malformed one, a wrong signature or a stale
    /// `iat` (HTTP 401, a WebSocket handshake 401). The reason is not told to the client.
    #[error("missing or invalid authorization")]
    Unauthorized,
    /// An API list names a module that does not exist: the listener does not start, nothing is widened.
    #[error("unknown API namespace `{0}`")]
    UnknownNamespace(String),
}

/// Namespaces this client served before and removed (geth-XDC never had them).
pub const REMOVED_NAMESPACES: &[&str] = &["parity", "reth", "mev"];

/// The registry of one transport: only the handlers of `namespaces` (geth `--http.api`, `--ws.api`;
/// `rpc/endpoints.go`, `node/rpcstack.go` `enableRPC`/`enableWS` with `rpc.Server.RegisterName`).
/// `admin`, `debug`, `miner`, `perm` and `personal` are served only when the list names them, so the defaults (`eth`, `net`,
/// `web3`) never expose them on any bind address. `personal` serves only `personal_listAccounts`
/// (`[]`: this node holds no RPC accounts, as `eth_accounts`). There is no wildcard.
pub fn registry(namespaces: &[String]) -> Result<Registry, Refusal> {
    let mut reg = Registry::default();
    // Namespaces removed in this release: a WARN and skipped, so an old `--http.api` list still starts
    // the listener (geth-XDC also only warns about modules it does not have).
    let namespaces: Vec<String> = namespaces
        .iter()
        .filter(|ns| {
            let removed = REMOVED_NAMESPACES.contains(&ns.to_ascii_lowercase().as_str());
            if removed {
                tracing::warn!(namespace = %ns, "API namespace removed in this release; ignored");
            }
            !removed
        })
        .cloned()
        .collect();
    let namespaces = namespaces.as_slice();
    for ns in namespaces {
        match ns.to_ascii_lowercase().as_str() {
            "eth" => {
                crate::eth::register(&mut reg);
                crate::xdc_ext::register(&mut reg);
                crate::pq_json::register_eth(&mut reg);
                crate::xdc::register_eth_heal(&mut reg);
                crate::xdc_v3::register_eth(&mut reg);
            }
            "engine" => crate::engine::register(&mut reg),
            "xdc" => crate::xdc::register(&mut reg),
            "net" => crate::net::register(&mut reg),
            "web3" => crate::web3::register(&mut reg),
            "txpool" => crate::txpool::register(&mut reg),
            "admin" => crate::admin::register(&mut reg),
            "debug" => {
                crate::debug::register(&mut reg);
                crate::xdc_v3::register_debug(&mut reg);
            }
            "xdpos" => {
                crate::xdpos::register(&mut reg);
                crate::pq_json::register_xdpos(&mut reg);
            }
            "erigon" => crate::erigon::register(&mut reg),
            "ots" => crate::ots::register(&mut reg),
            // history re-run with replaced code, opt-in as in Erigon and Nethermind
            "overlay" => crate::overlay::register(&mut reg),
            "trace" => crate::trace::register(&mut reg),
            "miner" => crate::ops_compat::register_miner(&mut reg),
            "health" => crate::health::register(&mut reg),
            "proof" => {
                crate::proof_ns::register(&mut reg);
                crate::proof_call::register(&mut reg);
            }
            "testing" => crate::testing::register(&mut reg),
            // relay block validation: opt-in, as in Reth
            "flashbots" => crate::flashbots::register(&mut reg),
            "perm" => crate::perm::register(&mut reg),
            "personal" => reg.add("personal_listAccounts", crate::server::Cost::C0, |_, _| {
                Ok(serde_json::json!([]))
            }),
            _ => return Err(Refusal::UnknownNamespace(ns.clone())),
        }
    }
    register_modules(&mut reg, namespaces);
    Ok(reg)
}

/// geth `rpc_modules` (`rpc/server.go` `RPCService.Modules`): every namespace of this transport,
/// as geth-XDC registers it (`XDPoS`, not the flag spelling `xdpos`; net2040 vector
/// `rpc_modules.jsonl`), and `rpc` itself, each at version `1.0`.
pub fn register_modules(reg: &mut Registry, namespaces: &[String]) {
    let mut m = serde_json::Map::new();
    for ns in namespaces
        .iter()
        .map(|n| n.to_ascii_lowercase())
        .chain(["rpc".to_owned()])
    {
        let name = if ns == "xdpos" {
            "XDPoS".to_owned()
        } else {
            ns
        };
        m.insert(name, serde_json::Value::String("1.0".into()));
    }
    let modules = serde_json::Value::Object(m);
    reg.add("rpc_modules", crate::server::Cost::C0, move |_, _| {
        Ok(modules.clone())
    });
    // OpenRPC document of the methods this listener serves (schemas may be untyped).
    let discover = discover_document(reg);
    reg.add("rpc.discover", crate::server::Cost::C0, move |_, _| {
        Ok(discover.clone())
    });
}

fn discover_method(name: &str, class: crate::server::Cost) -> serde_json::Value {
    let ns = name.split(['_', '.']).next().unwrap_or("rpc");
    let (params, unchecked) = match crate::arity::arity(name) {
        Some((min, max)) => (
            (0..max)
                .map(|i| {
                    serde_json::json!({"name": format!("arg{i}"), "required": i < min, "schema": {}})
                })
                .collect::<Vec<_>>(),
            false,
        ),
        None => (vec![], true),
    };
    let mut doc = serde_json::json!({
        "name": name,
        "summary": format!("{ns} namespace, class {class:?}"),
        "params": params,
        "result": {"name": "result", "schema": {}},
        "x-xone-namespace": ns,
        "x-xone-class": format!("{class:?}"),
    });
    if unchecked {
        doc["x-xone-params"] = serde_json::json!("unchecked");
    }
    doc
}

fn discover_document(reg: &Registry) -> serde_json::Value {
    let mut methods = Vec::new();
    for n in reg.names() {
        if n == "rpc.discover" {
            continue;
        }
        if let Some((c, _)) = reg.get(n) {
            methods.push(discover_method(n, *c));
        }
    }
    methods.push(discover_method("rpc.discover", crate::server::Cost::C0));
    serde_json::json!({
        "openrpc": "1.2.6",
        "info": {
            "title": "xOneRS JSON-RPC",
            "version": "1",
            "description": "OpenRPC document of the methods this listener serves (rpc.discover).",
        },
        "methods": methods,
    })
}

/// `--http.vhosts`, `--ws.origins` and `--rpc.jwtsecret`; `"*"` allows any host or origin. The
/// default is geth's: host `localhost` (an IP address is always accepted), origin `http://localhost`,
/// no authentication. `Host`, `Origin` and forwarding headers (`X-Forwarded-For`, `Forwarded`) never
/// grant access: only the JWT does.
#[derive(Clone)]
pub struct Policy {
    pub vhosts: Vec<String>,
    pub origins: Vec<String>,
    /// `--http.corsdomain`: the browser origins an HTTP response grants (geth `newCorsHandler`, which
    /// uses `rs/cors`). Empty: CORS is off and no permission header is sent. Separate from
    /// `origins`, the WebSocket handshake check.
    pub cors: Vec<String>,
    /// The 32-byte HS256 secret. `Some`: every request needs `Authorization: Bearer <jwt>`.
    pub jwt: Option<[u8; 32]>,
    /// `--http.rpcprefix` / `--ws.rpcprefix`: the URL path prefix JSON-RPC is served
    /// under; another path is answered 404. `None` serves every path.
    pub prefix: Option<String>,
    /// `--rpc.acl`: JWT `sub` to allowed method patterns (`eth_*`, `eth_blockNumber`, `*`).
    /// Empty: any authenticated principal may call every registered method, unless the token
    /// itself carries a `methods` claim.
    pub acl: BTreeMap<String, Vec<String>>,
    /// The Engine API listener (authrpc): every refused request is counted in
    /// [`engine_auth_refused`], so the node can tell "no consensus client" from "a consensus
    /// client with the wrong JWT secret".
    pub engine: bool,
}

/// Requests the Engine API listener refused at authentication, since start.
static ENGINE_AUTH_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `xone_engine_auth_failures_total`: requests the authrpc listener refused for a missing, stale
/// or wrongly signed JWT.
pub fn engine_auth_refused() -> u64 {
    ENGINE_AUTH_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// An authenticated RPC caller: JWT `sub` and optional method patterns from a `methods` claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub sub: Option<String>,
    pub methods: Option<Vec<String>>,
}

thread_local! {
    static WHO: RefCell<Option<Principal>> = const { RefCell::new(None) };
}

/// Binds `who` until the guard is dropped (HTTP and WebSocket request scope).
pub fn bind_principal(who: Option<Principal>) -> PrincipalBind {
    let prev = WHO.with(|w| w.replace(who));
    PrincipalBind(prev)
}

pub struct PrincipalBind(Option<Principal>);

impl Drop for PrincipalBind {
    fn drop(&mut self) {
        WHO.with(|w| *w.borrow_mut() = self.0.take());
    }
}

pub fn current_principal() -> Option<Principal> {
    WHO.with(|w| w.borrow().clone())
}

/// A method name matches a pattern: `*` any, `eth_*` a prefix, otherwise exact.
pub fn method_matches(pattern: &str, method: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(pre) = pattern.strip_suffix('*') {
        return method.starts_with(pre);
    }
    pattern == method
}

fn any_pattern(patterns: &[String], method: &str) -> bool {
    patterns.iter().any(|p| method_matches(p, method))
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("vhosts", &self.vhosts)
            .field("origins", &self.origins)
            .field("cors", &self.cors)
            .field("jwt", &self.jwt.map(|_| "<redacted>"))
            .field("prefix", &self.prefix)
            .field("acl", &self.acl)
            .field("engine", &self.engine)
            .finish()
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            vhosts: vec!["localhost".into()],
            origins: vec![],
            cors: vec![],
            jwt: None,
            prefix: None,
            acl: BTreeMap::new(),
            engine: false,
        }
    }
}

/// geth `node/jwt_handler.go`: the token's `iat` must be within 60 s of the local clock.
pub const JWT_IAT_SKEW_SECS: u64 = 60;
/// A longer `Authorization` value is refused before it is decoded.
const MAX_TOKEN_BYTES: usize = 1024;

/// HS256 only (geth `jwt.WithValidMethods([HS256])`): `alg: none` and every other algorithm fail.
fn decode_jwt(secret: &[u8; 32], token: &str, now: u64) -> Option<serde_json::Value> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use hmac::{Hmac, Mac};
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let mut it = token.split('.');
    let (Some(h), Some(p), Some(sig), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return None;
    };
    let json = |s: &str| {
        URL_SAFE_NO_PAD
            .decode(s)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    };
    let (Some(head), Some(claims), Ok(sig)) = (json(h), json(p), URL_SAFE_NO_PAD.decode(sig))
    else {
        return None;
    };
    if head.get("alg").and_then(serde_json::Value::as_str) != Some("HS256") {
        return None;
    }
    let Ok(mut mac) = Hmac::<sha2::Sha256>::new_from_slice(secret) else {
        return None;
    };
    mac.update(&token.as_bytes()[..h.len() + 1 + p.len()]);
    if mac.verify_slice(&sig).is_err() {
        return None;
    }
    let iat = claims.get("iat").and_then(serde_json::Value::as_u64)?;
    if iat.abs_diff(now) > JWT_IAT_SKEW_SECS {
        return None;
    }
    Some(claims)
}

/// An Engine API bearer token for `secret` with `iat = now`, as a consensus client builds it.
pub fn sign_jwt(secret: &[u8; 32], now: u64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use hmac::{Hmac, Mac};
    let msg = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(format!(r#"{{"iat":{now}}}"#))
    );
    let sig = match Hmac::<sha2::Sha256>::new_from_slice(secret) {
        Ok(mut mac) => {
            mac.update(msg.as_bytes());
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        }
        Err(_) => String::new(),
    };
    format!("{msg}.{sig}")
}

/// An Engine API bearer token signed with `secret`, `iat` within the allowed skew of `now`.
pub fn verify_jwt(secret: &[u8; 32], token: &str, now: u64) -> bool {
    decode_jwt(secret, token, now).is_some()
}

fn principal_from_claims(claims: &serde_json::Value) -> Result<Principal, Refusal> {
    let sub = claims
        .get("sub")
        .filter(|v| !v.is_null())
        .map(|v| v.as_str().map(str::to_owned).ok_or(Refusal::Unauthorized))
        .transpose()?;
    let methods = match claims.get("methods") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for v in a {
                let s = v.as_str().ok_or(Refusal::Unauthorized)?;
                if s.is_empty() {
                    return Err(Refusal::Unauthorized);
                }
                out.push(s.to_owned());
            }
            Some(out)
        }
        Some(_) => return Err(Refusal::Unauthorized),
    };
    Ok(Principal { sub, methods })
}

fn host_of(h: &str) -> &str {
    if let Some(rest) = h.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match h.rsplit_once(':') {
        Some((a, p)) if !a.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => a,
        _ => h,
    }
}

/// `(scheme, hostname, port)` of an origin or an origin rule; a rule without `://` has no scheme.
fn parts(o: &str) -> (String, String, String) {
    let o = o.to_ascii_lowercase();
    let (scheme, rest) = o.split_once("://").unwrap_or(("", &o));
    let rest = rest.split('/').next().unwrap_or("");
    let host = host_of(rest);
    let port = rest
        .strip_prefix(host)
        .and_then(|p| p.strip_prefix(':'))
        .unwrap_or("");
    (scheme.to_owned(), host.to_owned(), port.to_owned())
}

fn rule_allows(rule: &str, origin: &str) -> bool {
    let (rs, rh, rp) = parts(rule);
    let (os, oh, op) = parts(origin);
    (rs.is_empty() || rs == os) && (rh.is_empty() || rh == oh) && (rp.is_empty() || rp == op)
}

impl Policy {
    /// geth `checkPath` (`node/rpcstack.go:240`): with a prefix the request path must start
    /// with it; without one every path is served, as before the setting existed.
    pub fn check_path(&self, path: &str) -> bool {
        self.prefix.as_deref().is_none_or(|p| path.starts_with(p))
    }

    /// `virtualHostHandler`: no `Host`, an IP address, `*` or a listed name pass.
    pub fn check_host(&self, host: Option<&str>) -> Result<(), Refusal> {
        let Some(h) = host.filter(|h| !h.is_empty()) else {
            return Ok(());
        };
        let name = host_of(h).to_ascii_lowercase();
        let listed = |n: &str| self.vhosts.iter().any(|v| v.eq_ignore_ascii_case(n));
        if name.parse::<IpAddr>().is_ok() || listed("*") || listed(&name) {
            return Ok(());
        }
        Err(Refusal::InvalidHost)
    }

    /// geth `jwtHandler`: with a secret, `Authorization: Bearer <HS256 jwt>` with a fresh `iat` is
    /// required before anything is dispatched; without one every request passes.
    pub fn check_auth(&self, authorization: Option<&str>) -> Result<Option<Principal>, Refusal> {
        let r = self.check_auth_inner(authorization);
        if self.engine && r.is_err() {
            ENGINE_AUTH_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        r
    }

    fn check_auth_inner(&self, authorization: Option<&str>) -> Result<Option<Principal>, Refusal> {
        let Some(secret) = &self.jwt else {
            if !self.acl.is_empty() {
                return Err(Refusal::Unauthorized);
            }
            return Ok(None);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let token = authorization.and_then(|a| a.strip_prefix("Bearer "));
        let Some(t) = token else {
            return Err(Refusal::Unauthorized);
        };
        let claims = decode_jwt(secret, t.trim(), now).ok_or(Refusal::Unauthorized)?;
        let who = principal_from_claims(&claims)?;
        if !self.acl.is_empty() {
            let Some(sub) = who.sub.as_deref() else {
                return Err(Refusal::Unauthorized);
            };
            if !self.acl.contains_key(sub) {
                return Err(Refusal::Unauthorized);
            }
        }
        Ok(Some(who))
    }

    /// Whether `who` may invoke `method`. Unknown principals are already refused at auth time
    /// when an ACL is configured. A `methods` claim, when present, is an additional restriction.
    pub fn allows(&self, method: &str, who: Option<&Principal>) -> bool {
        let by_acl = match (self.acl.is_empty(), who.and_then(|w| w.sub.as_deref())) {
            (true, _) => true,
            (false, Some(sub)) => self.acl.get(sub).is_some_and(|p| any_pattern(p, method)),
            (false, None) => false,
        };
        let by_claim = match who.and_then(|w| w.methods.as_deref()) {
            None => true,
            Some(p) => any_pattern(p, method),
        };
        by_acl && by_claim
    }

    /// The method ACL of the current request (set by [`bind_principal`]).
    pub fn allow_method(&self, method: &str) -> bool {
        self.allows(method, current_principal().as_ref())
    }

    /// Load `--rpc.acl`: a JSON object mapping principal names to arrays of method patterns.
    pub fn load_acl(path: &Path) -> Result<BTreeMap<String, Vec<String>>, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("--rpc.acl {}: {e}", path.display()))?;
        let v: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("--rpc.acl {}: {e}", path.display()))?;
        let obj = v
            .as_object()
            .ok_or_else(|| format!("--rpc.acl {}: expected a JSON object", path.display()))?;
        let mut out = BTreeMap::new();
        for (k, v) in obj {
            if k.is_empty() {
                return Err(format!(
                    "--rpc.acl {}: empty principal name",
                    path.display()
                ));
            }
            let arr = v.as_array().ok_or_else(|| {
                format!(
                    "--rpc.acl {}: {k} must be an array of method patterns",
                    path.display()
                )
            })?;
            let mut pats = Vec::new();
            for p in arr {
                let s = p.as_str().ok_or_else(|| {
                    format!("--rpc.acl {}: {k} has a non-string pattern", path.display())
                })?;
                if s.is_empty() {
                    return Err(format!(
                        "--rpc.acl {}: {k} has an empty pattern",
                        path.display()
                    ));
                }
                pats.push(s.to_owned());
            }
            out.insert(k.clone(), pats);
        }
        Ok(out)
    }

    /// `rs/cors` origin check for `--http.corsdomain`: the `Access-Control-Allow-Origin` value to
    /// send for `origin`, or `None` (CORS off, no `Origin`, or not allowed). `*` allows any origin
    /// and is sent as `*`; a rule may hold one `*` wildcard (`https://*.example.org`); matching is
    /// case-blind. `null` is allowed only by a rule `null` or `*`. No credentials are ever granted.
    pub fn cors_allow(&self, origin: Option<&str>) -> Option<String> {
        let o = origin?.to_ascii_lowercase();
        if self.cors.iter().any(|r| r == "*") {
            return Some("*".into());
        }
        let ok = self.cors.iter().any(|r| {
            let r = r.to_ascii_lowercase();
            match r.split_once('*') {
                Some((pre, post)) => {
                    o.len() >= pre.len() + post.len() && o.starts_with(pre) && o.ends_with(post)
                }
                None => r == o,
            }
        });
        ok.then_some(o)
    }

    /// `wsHandshakeValidator`: a request without `Origin` is not a browser and passes.
    pub fn check_origin(&self, origin: Option<&str>) -> Result<(), Refusal> {
        let Some(o) = origin else {
            return Ok(());
        };
        let rules: Vec<&str> = if self.origins.is_empty() {
            vec!["http://localhost"]
        } else {
            self.origins.iter().map(String::as_str).collect()
        };
        if rules.contains(&"*") || rules.iter().any(|r| rule_allows(r, o)) {
            Ok(())
        } else {
            Err(Refusal::InvalidOrigin)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_rules() {
        let p = Policy {
            vhosts: vec!["node.example".into()],
            ..Policy::default()
        };
        assert!(p.check_host(Some("node.example:8545")).is_ok());
        assert!(p.check_host(Some("10.0.0.1:8545")).is_ok());
        assert!(p.check_host(Some("[::1]:8545")).is_ok());
        assert!(p.check_host(None).is_ok());
        assert_eq!(
            p.check_host(Some("evil.example")),
            Err(Refusal::InvalidHost)
        );
        assert!(Policy::default().check_host(Some("localhost:1")).is_ok());
    }

    #[test]
    fn origin_rules() {
        let p = Policy::default();
        assert!(p.check_origin(None).is_ok());
        assert!(p.check_origin(Some("http://localhost:3000")).is_ok());
        assert_eq!(
            p.check_origin(Some("http://evil.example")),
            Err(Refusal::InvalidOrigin)
        );
        let p = Policy {
            engine: false,
            vhosts: vec![],
            origins: vec!["https://app.example".into()],
            cors: vec![],
            jwt: None,
            prefix: None,
            acl: Default::default(),
        };
        assert!(p.check_origin(Some("https://APP.example")).is_ok());
        assert!(p.check_origin(Some("http://app.example")).is_err());
    }

    #[test]
    fn cors_rules() {
        assert_eq!(
            Policy::default().cors_allow(Some("https://a.example")),
            None
        );
        let p = Policy {
            cors: vec![
                "https://app.example".into(),
                "https://*.dapp.example".into(),
            ],
            ..Policy::default()
        };
        assert_eq!(
            p.cors_allow(Some("https://APP.example")).as_deref(),
            Some("https://app.example")
        );
        assert!(p.cors_allow(Some("https://x.dapp.example")).is_some());
        assert_eq!(p.cors_allow(Some("https://evil.example")), None);
        assert_eq!(p.cors_allow(Some("null")), None);
        assert_eq!(p.cors_allow(None), None);
        let any = Policy {
            cors: vec!["*".into()],
            ..Policy::default()
        };
        assert_eq!(any.cors_allow(Some("null")).as_deref(), Some("*"));
    }

    /// A token signed with `secret` over `claims`, the way a client builds one.
    pub(crate) fn jwt(secret: &[u8; 32], header: &str, claims: &str) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use hmac::{Hmac, Mac};
        let msg = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("any key length");
        mac.update(msg.as_bytes());
        format!(
            "{msg}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    /// only the Engine API listener counts its refusals.
    #[test]
    fn engine_listener_counts_refused_tokens() {
        let k = [7u8; 32];
        let engine = Policy {
            jwt: Some(k),
            engine: true,
            ..Policy::default()
        };
        let public = Policy {
            jwt: Some(k),
            ..Policy::default()
        };
        let before = engine_auth_refused();
        assert!(engine.check_auth(None).is_err());
        assert!(engine.check_auth(Some("Bearer not-a-jwt")).is_err());
        assert!(engine_auth_refused() >= before + 2);
        let mid = engine_auth_refused();
        assert!(public.check_auth(None).is_err());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let good = format!("Bearer {}", sign_jwt(&k, now));
        assert!(engine.check_auth(Some(&good)).is_ok());
        assert_eq!(
            engine_auth_refused(),
            mid,
            "a public refusal and a good token add nothing"
        );
    }

    #[test]
    fn jwt_rules() {
        let k = [7u8; 32];
        let hs = r#"{"alg":"HS256","typ":"JWT"}"#;
        let now = 1_700_000_000u64;
        let good = jwt(&k, hs, &format!(r#"{{"iat":{now}}}"#));
        assert!(verify_jwt(&k, &good, now));
        assert!(verify_jwt(&k, &good, now + 60));
        assert!(!verify_jwt(&k, &good, now + 61), "stale iat");
        assert!(!verify_jwt(&[8u8; 32], &good, now), "wrong secret");
        assert!(!verify_jwt(&k, &jwt(&k, hs, "{}"), now), "no iat");
        assert!(
            !verify_jwt(&k, &jwt(&k, hs, r#"{"iat":-1}"#), now),
            "negative iat"
        );
        let none = jwt(&k, r#"{"alg":"none"}"#, &format!(r#"{{"iat":{now}}}"#));
        assert!(!verify_jwt(&k, &none, now), "alg none");
        let unsigned = good.rsplit_once('.').unwrap().0.to_owned() + ".";
        assert!(!verify_jwt(&k, &unsigned, now), "empty signature");
        for bad in ["", "a.b", "a.b.c.d", "!!.!!.!!", &"a".repeat(2000)] {
            assert!(!verify_jwt(&k, bad, now), "{bad:.20}");
        }
        let p = Policy {
            jwt: Some(k),
            ..Policy::default()
        };
        assert_eq!(p.check_auth(None), Err(Refusal::Unauthorized));
        assert_eq!(
            p.check_auth(Some(&good)),
            Err(Refusal::Unauthorized),
            "no Bearer"
        );
        assert!(!format!("{p:?}").contains('7'));
        assert!(Policy::default().check_auth(None).is_ok());
    }

    #[test]
    fn method_acl_is_enforced_per_principal() {
        let mut p = Policy {
            jwt: Some([7u8; 32]),
            acl: BTreeMap::from([
                (
                    "reader".into(),
                    vec!["eth_*".into(), "net_*".into(), "web3_*".into()],
                ),
                ("admin".into(), vec!["*".into()]),
            ]),
            ..Policy::default()
        };
        let reader = Principal {
            sub: Some("reader".into()),
            methods: None,
        };
        let admin = Principal {
            sub: Some("admin".into()),
            methods: None,
        };
        assert!(p.allows("eth_blockNumber", Some(&reader)));
        assert!(!p.allows("admin_addPeer", Some(&reader)));
        assert!(p.allows("admin_addPeer", Some(&admin)));
        assert!(!p.allows("eth_blockNumber", None));
        let tighter = Principal {
            sub: Some("admin".into()),
            methods: Some(vec!["eth_*".into()]),
        };
        assert!(p.allows("eth_getLogs", Some(&tighter)));
        assert!(!p.allows("admin_addPeer", Some(&tighter)));
        assert!(!p.allows("admin_addPeer", None));
        let _ = p;
        // unknown sub is refused at check_auth
        let k = [7u8; 32];
        // `check_auth` reads the clock: a token signed with a fixed past `iat` is refused as stale
        // (`JWT_IAT_SKEW_SECS`), so these cases sign with the current time
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let hs = r#"{"alg":"HS256","typ":"JWT"}"#;
        let tok = jwt(&k, hs, &format!(r#"{{"iat":{now},"sub":"ghost"}}"#));
        p.jwt = Some(k);
        assert_eq!(
            p.check_auth(Some(&format!("Bearer {tok}"))),
            Err(Refusal::Unauthorized)
        );
        let tok = jwt(&k, hs, &format!(r#"{{"iat":{now},"sub":"reader"}}"#));
        let who = p
            .check_auth(Some(&format!("Bearer {tok}")))
            .unwrap()
            .unwrap();
        assert_eq!(who.sub.as_deref(), Some("reader"));
        // a known principal with a stale `iat` is refused (the per-principal ACL rule: within 60 s of the clock)
        let stale = jwt(
            &k,
            hs,
            &format!(
                r#"{{"iat":{},"sub":"reader"}}"#,
                now - (JWT_IAT_SKEW_SECS + 1)
            ),
        );
        assert_eq!(
            p.check_auth(Some(&format!("Bearer {stale}"))),
            Err(Refusal::Unauthorized)
        );
        // malformed methods claim
        let tok = jwt(
            &k,
            hs,
            &format!(r#"{{"iat":{now},"sub":"reader","methods":"eth_*"}}"#),
        );
        assert_eq!(
            p.check_auth(Some(&format!("Bearer {tok}"))),
            Err(Refusal::Unauthorized)
        );
    }
}
