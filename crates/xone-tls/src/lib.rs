//! One TLS policy for every rustls endpoint: the HTTP/WS RPC listeners, the custody listener, the
//! remote-signer client, the JSON-RPC client and the ethstats client. A [`Policy`] picks the
//! versions and the key exchange groups; [`warn_stand_alone`] warns when an endpoint is built
//! with [`Policy::Mlkem1024`]; [`report`] logs what a session negotiated and says so, once per
//! endpoint, when it was a classical group; [`Refusals`] logs a listener's failed handshakes.
//!
//! The default stays [`Policy::Compatible`] (TLS 1.3 and 1.2, `X25519MLKEM768` first, then the
//! classical groups), so XDC tools that have no hybrid group still connect. A strict policy is
//! opt-in per endpoint.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustls::{crypto::CryptoProvider, ConnectionCommon, NamedGroup, SupportedProtocolVersion};

/// The TLS versions and key exchange groups an endpoint offers or accepts. The certificate key
/// type (RSA, P-256, P-384, Ed25519) is whatever the operator's PEM files hold; the policy does
/// not restrict it.
///
/// `PqOnly` is not a CNSA 2.0 profile: it keeps `X25519MLKEM768` (ML-KEM-768, FIPS 203 category
/// 3). CNSA 2.0 asks for ML-KEM-1024; rustls 0.23.46 has no `SecP384r1MLKEM1024` group and lists
/// `MLKEM1024` alone only in its full group set, not in its defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Policy {
    /// The default. TLS 1.3 preferred and TLS 1.2 kept. `X25519MLKEM768` is offered first,
    /// then `X25519`, `secp256r1` and `secp384r1`, so a classical-only peer still connects.
    #[default]
    Compatible,
    /// TLS 1.3 only, same groups. A TLS 1.2-only peer is refused.
    Tls13,
    /// TLS 1.3 only and `X25519MLKEM768` only. A peer that does not offer the hybrid group is
    /// refused at the handshake.
    PqOnly,
    /// TLS 1.3 only and `MLKEM1024` (ML-KEM-1024 alone, FIPS 203 category 5, code point 0x0202)
    /// only. Not hybrid: there is no classical share beside it. Both ends must opt in, since the
    /// default group list does not offer it. Not a CNSA 2.0 profile either: that names
    /// `SecP384r1MLKEM1024`, which waits on rustls.
    Mlkem1024,
}

impl std::str::FromStr for Policy {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "compatible" => Ok(Self::Compatible),
            "tls13" => Ok(Self::Tls13),
            "pq-only" => Ok(Self::PqOnly),
            "mlkem1024" => Ok(Self::Mlkem1024),
            _ => Err("expected compatible, tls13, pq-only or mlkem1024"),
        }
    }
}

impl Policy {
    /// The aws-lc-rs provider with the `prefer-post-quantum` group order, narrowed to the
    /// hybrid group under `PqOnly` and to `MLKEM1024` under `Mlkem1024`. Both strict modes also
    /// offer `TLS13_AES_256_GCM_SHA384` only, so the session cipher is not weaker than the
    /// ML-KEM category (AES-128-GCM is category 1, ChaCha20-Poly1305 is not offered).
    pub fn provider(self) -> CryptoProvider {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        match self {
            Self::PqOnly => p
                .kx_groups
                .retain(|g| g.name() == NamedGroup::X25519MLKEM768),
            Self::Mlkem1024 => p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
            Self::Compatible | Self::Tls13 => {}
        }
        if matches!(self, Self::PqOnly | Self::Mlkem1024) {
            p.cipher_suites =
                vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
        }
        p
    }

    /// TLS 1.3 then 1.2 for `Compatible`; TLS 1.3 alone otherwise.
    pub fn versions(self) -> &'static [&'static SupportedProtocolVersion] {
        static TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
        match self {
            Self::Compatible => rustls::DEFAULT_VERSIONS,
            Self::Tls13 | Self::PqOnly | Self::Mlkem1024 => &TLS13_ONLY,
        }
    }
}

/// The rustls client config builder of `policy`: its provider and its versions. Every endpoint
/// builds its client config from here, so no endpoint can skip the policy
/// (`ci/check-tls-builders.sh` refuses any other builder call).
pub fn client_builder(
    policy: Policy,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(policy.provider()))
        .with_protocol_versions(policy.versions())
}

/// The rustls server config builder of `policy`. See [`client_builder`].
pub fn server_builder(
    policy: Policy,
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(policy.provider()))
        .with_protocol_versions(policy.versions())
}

/// A once-per-endpoint-kind warn latch: one `static` per endpoint kind and per warn. The
/// classical-group latch given to [`report`] and the stand-alone latch given to
/// [`warn_stand_alone`] are separate statics; neither uses up the other.
pub type WarnOnce = AtomicBool;

/// Warns when `endpoint` is built with [`Policy::Mlkem1024`]: its key exchange is `MLKEM1024`
/// alone, with no classical share. Call it where the endpoint's TLS config is built at start-up,
/// so a configured endpoint warns even when no peer ever completes a handshake. `once` is the
/// endpoint kind's own stand-alone latch (not its classical-group latch), so a process that builds
/// several endpoints of one kind (several remote-signer clients, several custody listeners) warns
/// once for that kind. Returns whether it warned.
pub fn warn_stand_alone(endpoint: &'static str, once: &WarnOnce, policy: Policy) -> bool {
    if policy != Policy::Mlkem1024 || once.swap(true, Ordering::Relaxed) {
        return false;
    }
    tracing::warn!(
        endpoint,
        "tls: configured with MLKEM1024 alone, a key exchange with no classical share (not hybrid); ECCG ACM v3.0 section 5.4 note 62 says MLWE-based KEMs shall be combined with a classical cryptomechanism; X25519MLKEM768, the default hybrid group, is the recommended choice; see docs/ops/rpc-tls.md"
    );
    true
}

/// Whether a session that negotiated `group` gets the classical warn, the first time only per
/// `once`. `X25519MLKEM768` never does; `MLKEM1024` never does either, because
/// [`warn_stand_alone`] already warned when the endpoint was built.
fn should_warn(once: &WarnOnce, group: Option<NamedGroup>) -> bool {
    match group {
        Some(NamedGroup::X25519MLKEM768 | NamedGroup::MLKEM1024) => false,
        _ => !once.swap(true, Ordering::Relaxed),
    }
}

/// Logs the negotiated version and key exchange group of `conn` at debug, and at warn the first
/// time (per `once`) an endpoint negotiates a classical group (no post-quantum share), so the
/// operator gets one signal, not one per connection. `MLKEM1024` alone is warned about at build
/// time by [`warn_stand_alone`], not here. Does nothing while the handshake is still running.
/// Never logs key material or peer data.
pub fn report<D>(endpoint: &'static str, once: &WarnOnce, conn: &ConnectionCommon<D>) {
    if conn.is_handshaking() {
        return;
    }
    let group = conn.negotiated_key_exchange_group().map(|g| g.name());
    let version = conn.protocol_version();
    count_session(endpoint, version, group);
    tracing::debug!(endpoint, ?version, ?group, "tls: negotiated");
    if should_warn(once, group) {
        tracing::warn!(
            endpoint,
            ?version,
            ?group,
            "tls: a session used a classical key exchange (no hybrid X25519MLKEM768); logged once per endpoint"
        );
    }
}

const ENDPOINTS: [&str; 7] = [
    "rpc listener",
    "rpc client",
    "kms client",
    "custody listener",
    "observability client",
    "remote signer",
    "other",
];
const VERSIONS: [&str; 3] = ["1.3", "1.2", "other"];
const GROUPS: [&str; 4] = ["X25519MLKEM768", "MLKEM1024", "classical", "unknown"];
static SESSIONS: [AtomicU64; ENDPOINTS.len() * VERSIONS.len() * GROUPS.len()] =
    [const { AtomicU64::new(0) }; ENDPOINTS.len() * VERSIONS.len() * GROUPS.len()];

fn session_slot(
    endpoint: &str,
    version: Option<rustls::ProtocolVersion>,
    group: Option<NamedGroup>,
) -> usize {
    let e = endpoint_slot(endpoint);
    let v = match version {
        Some(rustls::ProtocolVersion::TLSv1_3) => 0,
        Some(rustls::ProtocolVersion::TLSv1_2) => 1,
        _ => 2,
    };
    let g = match group {
        Some(NamedGroup::X25519MLKEM768) => 0,
        Some(NamedGroup::MLKEM1024) => 1,
        Some(_) => 2,
        None => 3,
    };
    (e * VERSIONS.len() + v) * GROUPS.len() + g
}

fn count_session(
    endpoint: &str,
    version: Option<rustls::ProtocolVersion>,
    group: Option<NamedGroup>,
) {
    SESSIONS[session_slot(endpoint, version, group)].fetch_add(1, Ordering::Relaxed);
}

/// Completed sessions seen by [`report`] since process start, as `(endpoint, version, group,
/// count)` with the non-zero rows only. `version` is `1.3`, `1.2` or `other`; `group` is
/// `X25519MLKEM768`, `MLKEM1024`, `classical` or `unknown`. This is the measurement the
/// classical-fallback sunset rule in `docs/ops/rpc-tls.md` reads. It counts; it changes no
/// behaviour.
pub fn session_counts() -> Vec<(&'static str, &'static str, &'static str, u64)> {
    let mut out = Vec::new();
    for (e, ep) in ENDPOINTS.iter().enumerate() {
        for (v, ver) in VERSIONS.iter().enumerate() {
            for (g, grp) in GROUPS.iter().enumerate() {
                let n =
                    SESSIONS[(e * VERSIONS.len() + v) * GROUPS.len() + g].load(Ordering::Relaxed);
                if n > 0 {
                    out.push((*ep, *ver, *grp, n));
                }
            }
        }
    }
    out
}

static REFUSED: [AtomicU64; ENDPOINTS.len()] = [const { AtomicU64::new(0) }; ENDPOINTS.len()];

fn endpoint_slot(endpoint: &str) -> usize {
    ENDPOINTS
        .iter()
        .position(|k| *k == endpoint)
        .unwrap_or(ENDPOINTS.len() - 1)
}

/// Failed server-side handshakes counted by every [`Refusals`] in this process, per endpoint kind,
/// as `(endpoint, count)`: one row for every kind of the fixed set, 0 until its first refusal, so
/// a scrape has a zero baseline and an alert on any increase sees the first one. An endpoint
/// outside the fixed set counts as `other`. A peer that only closed or reset the connection is
/// not counted.
pub fn refusal_counts() -> Vec<(&'static str, u64)> {
    ENDPOINTS
        .iter()
        .zip(&REFUSED)
        .map(|(e, n)| (*e, n.load(Ordering::Relaxed)))
        .collect()
}

/// Whole seconds since the first call in this process, from the monotonic clock. The `now_s` for
/// [`Refusals::report`]: a wall clock that steps back (NTP, VM resume) would silence the warn.
pub fn monotonic_s() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

/// How often a listener's [`Refusals`] warns at most.
pub const REFUSAL_WARN_EVERY_S: u64 = 300;

/// One listener's failed handshakes (a TLS version or key exchange group outside its policy, a
/// bad client certificate, a timeout), so a strict policy never fails silently on the server side.
#[derive(Debug, Default)]
pub struct Refusals {
    count: AtomicU64,
    next_warn_s: AtomicU64,
}

impl Refusals {
    pub const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            next_warn_s: AtomicU64::new(0),
        }
    }

    /// Logs `err` at debug every time and at warn at most once per [`REFUSAL_WARN_EVERY_S`]
    /// (`now_s` is a monotonic seconds clock, see [`monotonic_s`]), so a stream of bad clients cannot use up the warn. A peer
    /// that only closed or reset the connection (a port scan, a TCP health check) is logged at
    /// debug and not counted. `err` is the TLS or I/O error; it carries no key material. Returns
    /// true when it warned.
    pub fn report(&self, endpoint: &'static str, err: &std::io::Error, now_s: u64) -> bool {
        tracing::debug!(endpoint, error = %err, "tls: handshake failed");
        if closed_by_peer(err.kind()) {
            return false;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        REFUSED[endpoint_slot(endpoint)].fetch_add(1, Ordering::Relaxed);
        let next = self.next_warn_s.load(Ordering::Relaxed);
        let due = now_s.saturating_add(REFUSAL_WARN_EVERY_S);
        let warn = now_s >= next
            && self
                .next_warn_s
                .compare_exchange(next, due, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
        if warn {
            tracing::warn!(
                endpoint,
                error = %err,
                "tls: a client handshake failed; check the client's TLS version, key exchange group and certificate against the listener's policy; logged at most once every 5 minutes per listener"
            );
        }
        warn
    }

    /// The failed handshakes counted so far (not the peers that only closed).
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

/// The peer went away without a TLS answer: not a policy refusal.
fn closed_by_peer(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind as K;
    matches!(
        kind,
        K::UnexpectedEof | K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusal clock starts near 0 and never goes back; it does not read `SystemTime`.
    #[test]
    fn monotonic_s_never_steps_back_and_is_not_the_wall_clock() {
        let a = monotonic_s();
        let b = monotonic_s();
        assert!(b >= a);
        assert!(
            a < 3600,
            "a process-start anchor, not seconds since the epoch"
        );
    }

    #[test]
    fn policy_names_select_the_expected_tls_policy() {
        for (name, policy) in [
            ("compatible", Policy::Compatible),
            ("tls13", Policy::Tls13),
            ("pq-only", Policy::PqOnly),
            ("mlkem1024", Policy::Mlkem1024),
        ] {
            assert_eq!(name.parse(), Ok(policy));
        }
        for invalid in ["", "1.3", "PQ-ONLY", "unknown", "compatible "] {
            let err = invalid.parse::<Policy>().err();
            assert_eq!(
                err,
                Some("expected compatible, tls13, pq-only or mlkem1024")
            );
        }
    }

    #[test]
    fn only_pq_only_narrows_the_groups_and_versions() {
        let names = |p: Policy| -> Vec<NamedGroup> {
            p.provider().kx_groups.iter().map(|g| g.name()).collect()
        };
        assert_eq!(names(Policy::PqOnly), vec![NamedGroup::X25519MLKEM768]);
        assert_eq!(names(Policy::Mlkem1024), vec![NamedGroup::MLKEM1024]);
        // the default group list and the TLS 1.2 fallback stay as shipped
        assert_eq!(
            names(Policy::default()),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
        for p in [Policy::Compatible, Policy::Tls13] {
            assert_eq!(names(p)[0], NamedGroup::X25519MLKEM768, "{p:?}");
            assert!(names(p).len() > 1, "{p:?}");
        }
        assert_eq!(Policy::Compatible.versions().len(), 2);
        assert_eq!(Policy::Tls13.versions().len(), 1);
        assert_eq!(Policy::PqOnly.versions().len(), 1);
        assert_eq!(Policy::Mlkem1024.versions().len(), 1);
    }

    #[test]
    fn only_the_strict_pq_modes_narrow_the_cipher_suite_to_aes_256_gcm() {
        let suites = |p: Policy| -> Vec<rustls::CipherSuite> {
            p.provider()
                .cipher_suites
                .iter()
                .map(|c| c.suite())
                .collect()
        };
        for p in [Policy::PqOnly, Policy::Mlkem1024] {
            assert_eq!(
                suites(p),
                vec![rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]
            );
        }
        for p in [Policy::Compatible, Policy::Tls13] {
            assert!(suites(p).len() > 1, "{p:?} keeps the shipped suite list");
        }
    }

    #[test]
    fn sessions_are_counted_per_endpoint_version_and_group() {
        use rustls::ProtocolVersion as V;
        let get = |e: &str, v: &str, g: &str| {
            session_counts()
                .into_iter()
                .find(|r| (r.0, r.1, r.2) == (e, v, g))
                .map_or(0, |r| r.3)
        };
        let (b13, b12, bk) = (
            get("custody listener", "1.3", "X25519MLKEM768"),
            get("custody listener", "1.2", "classical"),
            get("other", "other", "unknown"),
        );
        count_session(
            "custody listener",
            Some(V::TLSv1_3),
            Some(NamedGroup::X25519MLKEM768),
        );
        count_session(
            "custody listener",
            Some(V::TLSv1_2),
            Some(NamedGroup::X25519),
        );
        count_session(
            "custody listener",
            Some(V::TLSv1_2),
            Some(NamedGroup::secp256r1),
        );
        count_session("no such endpoint", None, None);
        assert_eq!(get("custody listener", "1.3", "X25519MLKEM768"), b13 + 1);
        assert_eq!(get("custody listener", "1.2", "classical"), b12 + 2);
        assert_eq!(get("other", "other", "unknown"), bk + 1);
    }

    #[test]
    fn a_classical_session_warns_once_and_the_hybrid_group_never() {
        let once = WarnOnce::new(false);
        assert!(!should_warn(&once, Some(NamedGroup::X25519MLKEM768)));
        assert!(should_warn(&once, Some(NamedGroup::X25519)));
        assert!(!should_warn(&once, Some(NamedGroup::secp256r1)), "once");
        assert!(!should_warn(&once, None), "once");
        let none = WarnOnce::new(false);
        assert!(should_warn(&none, None), "no group at all is not hybrid");
    }

    #[test]
    fn the_mlkem1024_policy_warns_when_built_and_not_again_per_session() {
        for p in [Policy::Compatible, Policy::Tls13, Policy::PqOnly] {
            let fresh = WarnOnce::new(false);
            assert!(!warn_stand_alone("test endpoint", &fresh, p), "{p:?}");
            assert!(
                !fresh.load(Ordering::Relaxed),
                "{p:?} leaves the latch unused"
            );
        }
        let kind = WarnOnce::new(false);
        assert!(warn_stand_alone("test endpoint", &kind, Policy::Mlkem1024));
        assert!(
            !warn_stand_alone("test endpoint", &kind, Policy::Mlkem1024),
            "a second endpoint of the same kind does not warn again"
        );
        let other_kind = WarnOnce::new(false);
        assert!(
            warn_stand_alone("other endpoint", &other_kind, Policy::Mlkem1024),
            "another kind still warns"
        );
        // The one group each policy offers first is the one a peer of the same policy negotiates.
        let first = |p: Policy| Some(p.provider().kx_groups[0].name());
        let once = WarnOnce::new(false);
        assert!(!should_warn(&once, first(Policy::Mlkem1024)));
        assert!(!should_warn(&once, first(Policy::default())));
        assert!(
            !once.load(Ordering::Relaxed),
            "MLKEM1024 and the hybrid group keep the classical warn unused"
        );
    }

    #[test]
    fn a_refused_handshake_warns_again_only_after_the_interval() {
        use std::io::{Error, ErrorKind as K};
        let tls = |m: &str| Error::new(K::InvalidData, m.to_owned());
        let r = Refusals::new();
        let alert = tls("received fatal alert: HandshakeFailure");
        assert!(r.report("test listener", &alert, 1_000));
        assert!(
            !r.report("test listener", &tls("peer is incompatible"), 1_000),
            "a burst warns once"
        );
        let later = 1_000 + REFUSAL_WARN_EVERY_S;
        assert!(!r.report("test listener", &alert, later - 1), "not yet");
        assert!(r.report("test listener", &alert, later), "warns again");
        assert_eq!(r.count(), 4);
    }

    /// `xone_tls_refusals_total{endpoint}`: a refusal moves its own endpoint's row by one, an
    /// unknown endpoint counts as `other`, a peer that only closed moves nothing, and every
    /// endpoint kind has a row.
    #[test]
    fn refusal_counts_move_per_endpoint_and_skip_a_closed_peer() {
        use std::io::{Error, ErrorKind as K};
        let get = |e: &str| {
            refusal_counts()
                .into_iter()
                .find(|r| r.0 == e)
                .map_or(0, |r| r.1)
        };
        let (custody, rpc, other) = (get("custody listener"), get("rpc listener"), get("other"));
        let r = Refusals::new();
        let alert = Error::new(K::InvalidData, "received fatal alert: HandshakeFailure");
        r.report("custody listener", &alert, 1_000);
        r.report("custody listener", &alert, 1_000);
        r.report("no such endpoint", &alert, 1_000);
        r.report("custody listener", &Error::from(K::ConnectionReset), 1_000);
        assert_eq!(get("custody listener"), custody + 2);
        assert!(get("other") > other, "an unknown endpoint is other");
        assert_eq!(get("rpc listener"), rpc, "another endpoint does not move");
        let rows: Vec<_> = refusal_counts().into_iter().map(|r| r.0).collect();
        assert_eq!(rows, ENDPOINTS, "every endpoint kind, zero or not");
    }

    #[test]
    fn a_peer_that_only_closes_is_not_counted_and_does_not_use_up_the_warn() {
        use std::io::{Error, ErrorKind as K};
        let r = Refusals::new();
        for kind in [
            K::UnexpectedEof,
            K::ConnectionReset,
            K::ConnectionAborted,
            K::BrokenPipe,
        ] {
            assert!(
                !r.report("test listener", &Error::from(kind), 0),
                "{kind:?}"
            );
        }
        assert_eq!(r.count(), 0, "a probe is not a refusal");
        assert!(
            r.report("test listener", &Error::from(K::TimedOut), 0),
            "a timeout warns"
        );
    }
}
