//! The endpoints the services actually bound, for the one-line startup summary. A service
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
/// so a page on a rebinding DNS name cannot reach a loopback listener.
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

/// The request head carries an `Origin` that is not this same host (`http(s)://<Host>`), or
/// more than one `Origin` or `Host`. No `Origin` at all is not foreign: a same-origin GET and a
/// non-browser client send none.
pub fn origin_is_foreign(head: &str) -> bool {
    let vals = |name: &str| -> Vec<&str> {
        head.split("\r\n")
            .skip(1)
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
            })
            .collect()
    };
    let (origin, host) = (vals("origin"), vals("host"));
    match (origin.as_slice(), host.as_slice()) {
        ([], _) => false,
        ([o], [h]) => !["http://", "https://"].iter().any(|sch| {
            o.get(..sch.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(sch))
                && o[sch.len()..].eq_ignore_ascii_case(h)
        }),
        _ => true,
    }
}

/// The request head carries `Content-Type: application/json`. A browser sends a cross-site POST
/// without a CORS preflight only with a "simple" content type, so requiring JSON stops it.
pub fn content_type_is_json(head: &str) -> bool {
    head.split("\r\n").skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("content-type")
                && v.trim()
                    .to_ascii_lowercase()
                    .starts_with("application/json")
        })
    })
}

/// A warning line when a debug listener binds a non-loopback address.
pub fn is_loopback(addr: &str) -> bool {
    addr.eq_ignore_ascii_case("localhost")
        || addr
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub fn warn_unless_loopback(service: &str, addr: &str) {
    if !is_loopback(addr) {
        eprintln!("WARN {service}: listening on {addr}, not a loopback address: any host that reaches it can use it");
    }
}

/// Guards a credential sent over plain HTTP to `host` (a name or IP, optionally `:port` or
/// `[v6]:port`). Loopback passes silently. Another host is refused unless `allow` is set; with
/// `allow` the send goes ahead with a WARN line (opt-in).
pub fn guard_secret_in_clear(service: &str, host: &str, allow: bool) -> Result<(), String> {
    let name = match host.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or(r),
        None => match host.rsplit_once(':') {
            Some((a, _)) if !a.contains(':') => a,
            _ => host,
        },
    };
    if is_loopback(name) {
        return Ok(());
    }
    if !allow {
        return Err(format!("{service}: refusing to send the credential in clear over http:// to {name}; use https://, a loopback endpoint, or --{service}.allow-plaintext"));
    }
    eprintln!("WARN {service}: the credential goes in clear over http:// to {name}; use https://, a loopback endpoint or a TLS proxy");
    Ok(())
}

/// The connections a side listener (pprof, light RPC) serves at once:
/// each one holds a thread, so a client cannot make the listener start threads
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
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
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

    /// a credential over plain HTTP to a non-loopback host is refused without the opt-in, and
    /// passes (with a WARN) with it; loopback always passes.
    #[test]
    fn credential_over_plaintext_to_a_remote_host_needs_the_opt_in() {
        for h in [
            "203.0.113.9:8086",
            "influx.corp:8086",
            "[2001:db8::1]:8086",
            "2001:db8::1",
        ] {
            let e = guard_secret_in_clear("t", h, false).unwrap_err();
            assert!(e.contains("--t.allow-plaintext"), "{e}");
            assert!(guard_secret_in_clear("t", h, true).is_ok(), "{h}");
        }
        for h in [
            "127.0.0.1:8086",
            "localhost:8086",
            "[::1]:8086",
            "::1",
            "127.0.0.1",
        ] {
            assert!(guard_secret_in_clear("t", h, false).is_ok(), "{h}");
        }
    }

    fn any_ip() -> impl proptest::strategy::Strategy<Value = std::net::IpAddr> {
        use proptest::prelude::*;
        prop_oneof![
            any::<[u8; 4]>().prop_map(std::net::IpAddr::from),
            any::<[u8; 4]>().prop_map(|o| std::net::IpAddr::from([127, o[1], o[2], o[3]])),
            any::<[u8; 16]>().prop_map(std::net::IpAddr::from),
            Just(std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST)),
        ]
    }

    proptest::proptest! {
        /// A push URL's credential is refused without the opt-in exactly when the URL
        /// scheme is `http` and the host is not loopback, for the host form either pusher passes.
        #[test]
        fn prop_credential_in_clear_matches_the_url_scheme(
            ip in any_ip(),
            tls in proptest::prelude::any::<bool>(),
            port in proptest::option::of(1u16..),
        ) {
            let host = match ip {
                std::net::IpAddr::V4(a) => a.to_string(),
                std::net::IpAddr::V6(a) => format!("[{a}]"),
            };
            let scheme = if tls { "https" } else { "http" };
            let url = match port {
                Some(p) => format!("{scheme}://{host}:{p}/m"),
                None => format!("{scheme}://{host}/m"),
            };
            let t = crate::observe::wire::parse_target(&url, ["https", "http"], "/").unwrap();
            proptest::prop_assert_eq!(t.tls, tls);
            let want = !tls && !ip.is_loopback();
            for h in [t.host.clone(), t.authority()] {
                let refused = !t.tls && guard_secret_in_clear("t", &h, false).is_err();
                proptest::prop_assert_eq!(refused, want, "{} via {}", url, h);
                proptest::prop_assert!(guard_secret_in_clear("t", &h, true).is_ok());
            }
        }
    }

    /// a side listener holds at most `max` connections; a closed one frees its slot.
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
        let req = |h: &str| format!("POST / HTTP/1.1\r\n{h}Content-Length: 0");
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
