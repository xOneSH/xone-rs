//! Nethermind `health_nodeStatus` (#2240), served only when the API list names `health`. The
//! node is healthy when `/readyz` would answer 200; `errors` are the `/readyz` causes and
//! `messages` say them in words.

use crate::{
    server::{Cost, Registry},
    types::RpcError,
};
use serde_json::json;

pub fn register(r: &mut Registry) {
    r.add("health_nodeStatus", Cost::C0, |c, _| {
        let why =
            c.be.net
                .not_ready_reasons()
                .ok_or_else(|| RpcError::server("health is not served by this node"))?;
        let words = crate::http_health::words;
        Ok(json!({
            "healthy": why.is_empty(),
            "messages": why.iter().map(|w| words(w)).collect::<Vec<_>>(),
            "errors": why,
            "isSyncing": why.iter().any(|w| w == "syncing"),
        }))
    });
}
