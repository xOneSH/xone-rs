//! A documented [`NodeBuilder`] for using xOneRS as a library (#198).
//!
//! Replace RPC modules (and later, additional services) before [`NodeBuilder::build`]
//! calls the same assembly path as the `xone` binary (`services::build`).

use crate::{
    datadir,
    lifecycle::Service,
    services::{self, Built},
    Config,
};

/// Assembles a node from a [`Config`], with replaceable RPC modules and extra services.
///
/// ```no_run
/// use xone_node::{Config, NodeBuilder};
/// let mut cfg = Config::default();
/// cfg.datadir = "./xone-data".into();
/// let built = NodeBuilder::new(cfg)
///     .rpc_modules(["eth", "net", "web3"])
///     .build()
///     .unwrap();
/// // built.node.start()?;
/// let _ = built;
/// ```
pub struct NodeBuilder {
    cfg: Config,
    stamp: String,
    extras: Vec<Box<dyn Service>>,
    rpc_extensions: Vec<crate::exex::RpcExtension>,
}

impl NodeBuilder {
    /// Starts from an operator config. Chain identity is resolved from the datadir and the
    /// profile when [`Self::build`] runs.
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            stamp: format!("xOne/library/{}", env!("CARGO_PKG_VERSION")),
            extras: vec![],
            rpc_extensions: vec![],
        }
    }

    /// Version stamp announced to peers (the binary uses its own).
    pub fn stamp(mut self, stamp: impl Into<String>) -> Self {
        self.stamp = stamp.into();
        self
    }

    /// Replaces the HTTP and WebSocket namespace lists (`--http.api` / `--ws.api`).
    pub fn rpc_modules(mut self, modules: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let v: Vec<String> = modules.into_iter().map(Into::into).collect();
        self.cfg.http.api = v.clone();
        self.cfg.ws.api = v;
        self
    }

    /// The effective HTTP/WS namespace list after [`Self::rpc_modules`].
    pub fn modules(&self) -> &[String] {
        &self.cfg.http.api
    }

    /// Adds a service that starts after the packaged ones (RPC, networking, the chain).
    pub fn service(mut self, s: Box<dyn Service>) -> Self {
        self.extras.push(s);
        self
    }

    /// Adds RPC namespace `namespace` (#1520, ADR-012 rule 5): `register` adds its
    /// `<namespace>_*` methods. It is served on each listener whose API list names it, with the
    /// same transport, policy and quotas as the built-in ones. A built-in or repeated namespace
    /// stops [`Self::build`]. In-process extensions attach with `built.core.exex_register(id)`.
    pub fn extend_rpc_modules(
        mut self,
        namespace: impl Into<String>,
        register: impl Fn(&mut xone_rpc::server::Registry) + Send + Sync + 'static,
    ) -> Self {
        self.rpc_extensions.push(crate::exex::RpcExtension {
            namespace: namespace.into(),
            register: std::sync::Arc::new(register),
        });
        self
    }

    /// Resolves the chain from the config and datadir and assembles the node.
    pub fn build(self) -> Result<Built, String> {
        crate::exex::install_rpc_extensions(self.rpc_extensions)?;
        let (marker, spec, genesis) =
            datadir::prepare_chain(&self.cfg).map_err(|e| e.to_string())?;
        let mut built = services::build(&self.cfg, &marker, spec, &genesis, &self.stamp)?;
        for s in self.extras {
            built.node.add(s);
        }
        Ok(built)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_modules_replace_both_http_and_ws_lists() {
        let b = NodeBuilder::new(Config::default()).rpc_modules(["eth", "debug"]);
        assert_eq!(b.modules(), &["eth".to_string(), "debug".to_string()]);
        assert_eq!(b.cfg.http.api, b.cfg.ws.api);
        assert_eq!(b.cfg.ws.api, vec!["eth".to_string(), "debug".to_string()]);
    }
}
