//! The endpoints the services actually bound (#710), for the one-line startup summary. A service
//! records an endpoint only after its listener is bound, so the summary shows real ports (`:0`
//! resolved) and nothing for a listener that failed. Addresses and paths only: never a secret.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, OnceLock,
};

fn reg() -> &'static Mutex<Vec<(String, String)>> {
    static R: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Vec::new()))
}

/// Records that `kind` (http, ws, ipc, p2p, metrics) is served at `at`.
pub fn record(kind: &str, at: impl std::fmt::Display) {
    if let Ok(mut r) = reg().lock() {
        r.push((kind.to_owned(), at.to_string()));
    }
}

/// Every recorded endpoint, in the order the services started.
pub fn all() -> Vec<(String, String)> {
    reg().lock().map(|r| r.clone()).unwrap_or_default()
}

/// `http 127.0.0.1:8545, ws [::1]:8546, …`, or `no listeners`.
pub fn summary(list: &[(String, String)]) -> String {
    if list.is_empty() {
        return "no listeners".into();
    }
    list.iter()
        .map(|(k, a)| format!("{k} {a}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The `Host` header of an HTTP request head names this machine: `localhost` or an IP literal,
/// with an optional port (the RPC `vhosts` default). A missing header or any other name is refused,
/// so a page on a rebinding DNS name cannot reach a loopback listener (#1606).
pub fn host_header_is_local(head: &str) -> bool {
    let Some(host) = head.split("\r\n").skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
    }) else {
        return false;
    };
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        match host.rsplit_once(':') {
            Some((a, p)) if !a.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => a,
            _ => host,
        }
    };
    name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::IpAddr>().is_ok()
}

/// A warning line when a debug listener binds a non-loopback address (#1606).
pub fn warn_unless_loopback(service: &str, addr: &str) {
    let local = addr.eq_ignore_ascii_case("localhost")
        || addr
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !local {
        eprintln!("WARN {service}: listening on {addr}, not a loopback address: any host that reaches it can use it");
    }
}

/// The connections a side listener (pprof, MCP, light RPC, dev explorer) serves at once
/// (GAP-1307): each one holds a thread, so a client cannot make the listener start threads
/// without bound. Over the cap a new connection is closed at once.
#[derive(Clone)]
pub struct ConnSlots {
    live: Arc<AtomicUsize>,
    max: usize,
}

/// One connection slot, given back when it is dropped.
pub struct ConnSlot(Arc<AtomicUsize>);

impl ConnSlots {
    pub fn new(max: usize) -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            max: max.max(1),
        }
    }

    /// A slot, or `None` when `max` connections are open.
    pub fn take(&self) -> Option<ConnSlot> {
        let max = self.max;
        self.live
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| ConnSlot(Arc::clone(&self.live)))
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GAP-1307: a side listener holds at most `max` connections; a closed one frees its slot.
    #[test]
    fn audit_gap1307_side_listener_slots_are_capped_and_come_back() {
        let slots = ConnSlots::new(3);
        let held: Vec<ConnSlot> = (0..5).filter_map(|_| slots.take()).collect();
        assert_eq!(held.len(), 3);
        assert!(slots.take().is_none());
        drop(held);
        assert!(slots.take().is_some());
    }

    #[test]
    fn summary_lists_endpoints_in_order() {
        assert_eq!(summary(&[]), "no listeners");
        let l = vec![
            ("http".into(), "127.0.0.1:8545".into()),
            ("p2p".into(), "0.0.0.0:30303".into()),
        ];
        assert_eq!(summary(&l), "http 127.0.0.1:8545, p2p 0.0.0.0:30303");
    }

    #[test]
    fn only_a_local_host_header_passes() {
        let req = |h: &str| format!("POST /mcp HTTP/1.1\r\n{h}Content-Length: 0");
        for ok in [
            "Host: 127.0.0.1:8755\r\n",
            "host: localhost\r\n",
            "Host: [::1]:8755\r\n",
            "Host: 10.0.0.5\r\n",
        ] {
            assert!(host_header_is_local(&req(ok)), "{ok}");
        }
        for bad in [
            "Host: attacker.example\r\n",
            "Host: localhost.evil:80\r\n",
            "",
        ] {
            assert!(!host_header_is_local(&req(bad)), "{bad}");
        }
    }
}
