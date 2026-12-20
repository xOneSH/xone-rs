//! Discover and compare checkpoint providers before fallback synchronization.
//!
//! The operator supplies an allowlist of HTTPS (or loopback HTTP) providers. A checkpoint
//! is accepted only when it matches an explicit pin or a quorum of signed manifests agree
//! on the same anchor. Dynamic discovery is off by default. A health response alone cannot
//! select a checkpoint.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::time::Duration;

use alloy_primitives::{hex, B256};
use serde::Serialize;

use crate::observe::wire::{connect, parse_target};
use crate::snapshot_serve::{check_signature, ServeManifest};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("no checkpoint providers were given")]
    NoProviders,
    #[error("plaintext HTTP is only allowed for a loopback host; use https://: {0}")]
    NotHttps(String),
    #[error("no provider returned a signed checkpoint")]
    Unavailable,
    #[error("providers disagree on the checkpoint anchor")]
    Conflict,
    #[error("quorum not met: {have} agreeing provider(s), need {need}")]
    NoQuorum { have: usize, need: usize },
    #[error("no provider matched the pinned checkpoint {0}")]
    PinMismatch(B256),
    #[error("a health response alone cannot select a checkpoint")]
    HealthOnly,
    #[error("invalid checkpoint hash: {0}")]
    BadHash(String),
    #[error("{0}")]
    Msg(String),
}

/// How a provider may answer.
#[derive(Debug, Clone)]
pub enum Reply {
    /// Liveness only: not enough to establish trust.
    Health,
    /// Signed XSS1 manifest with anchor, state root and digest proof.
    Manifest(ServeManifest),
    /// Suggested extra providers; ignored unless [`Policy::discover`] is set.
    Peers(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub providers: Vec<String>,
    pub pin: Option<B256>,
    /// 0 means a simple majority of the allowlist (`n/2 + 1`).
    pub quorum: usize,
    pub discover: bool,
    /// When set, each manifest's HMAC is checked with this serve token.
    pub token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Selected {
    pub provider: String,
    pub chain_id: u64,
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    pub sha256: String,
    pub snapshot_url: String,
    pub pinned: bool,
    pub votes: usize,
}

pub fn parse_hash(s: &str) -> Result<B256, Error> {
    let t = s.trim().trim_start_matches("0x");
    let mut raw = [0u8; 32];
    hex::decode_to_slice(t, &mut raw).map_err(|_| Error::BadHash(s.to_owned()))?;
    Ok(B256::from(raw))
}

/// HTTPS required; plaintext HTTP only on loopback.
pub fn check_url(url: &str) -> Result<(), Error> {
    let t = parse_target(url, ["https", "http"], "/").map_err(Error::Msg)?;
    if !t.tls && !matches!(t.host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return Err(Error::NotHttps(url.to_owned()));
    }
    Ok(())
}

pub fn majority(n: usize) -> usize {
    n / 2 + 1
}

fn snapshot_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/snapshot") {
        b.to_owned()
    } else {
        format!("{b}/snapshot")
    }
}

/// Select a checkpoint from the allowlist. `fetch` is called only for URLs that pass
/// [`check_url`]. Extra URLs returned as [`Reply::Peers`] are queried only when
/// `policy.discover` is true, and still have to pass the HTTPS rule.
pub fn select(
    policy: &Policy,
    mut fetch: impl FnMut(&str) -> Result<Reply, Error>,
) -> Result<Selected, Error> {
    if policy.providers.is_empty() {
        return Err(Error::NoProviders);
    }
    for u in &policy.providers {
        check_url(u)?;
    }
    let mut queue = policy.providers.clone();
    let mut seen = std::collections::BTreeSet::new();
    let mut offers: Vec<(String, ServeManifest)> = Vec::new();
    let mut health = 0usize;
    let mut failed = 0usize;

    while let Some(url) = queue.pop() {
        if !seen.insert(url.clone()) {
            continue;
        }
        if let Err(e) = check_url(&url) {
            // a discovered non-https peer is skipped, not a hard failure of the allowlist
            if policy.providers.iter().any(|p| p == &url) {
                return Err(e);
            }
            continue;
        }
        match fetch(&url) {
            Ok(Reply::Health) => health += 1,
            Ok(Reply::Peers(extra)) => {
                health += 1;
                if policy.discover {
                    queue.extend(extra);
                }
            }
            Ok(Reply::Manifest(m)) => {
                if let Some(t) = &policy.token {
                    if check_signature(t, &m).is_err() {
                        failed += 1;
                        continue;
                    }
                } else if m.signature.is_empty() {
                    // proof material is required; a bare health-like body is not a checkpoint
                    health += 1;
                    continue;
                }
                offers.push((url, m));
            }
            Err(_) => failed += 1,
        }
    }

    if offers.is_empty() {
        if health > 0 && failed == 0 {
            return Err(Error::HealthOnly);
        }
        if health > 0 && offers.is_empty() {
            // mix of health and unavailable, still no checkpoint
            if failed > 0 && health + failed == seen.len() {
                return Err(Error::HealthOnly);
            }
        }
        return Err(Error::Unavailable);
    }

    if let Some(pin) = policy.pin {
        let hits: Vec<_> = offers
            .iter()
            .filter(|(_, m)| m.anchor_hash == pin)
            .collect();
        if hits.is_empty() {
            return Err(Error::PinMismatch(pin));
        }
        let (url, m) = hits[0];
        return Ok(picked(url, m, hits.len(), true));
    }

    let need = if policy.quorum == 0 {
        majority(policy.providers.len())
    } else {
        policy.quorum
    };
    let mut groups: BTreeMap<(u64, B256, B256), Vec<usize>> = BTreeMap::new();
    for (i, (_, m)) in offers.iter().enumerate() {
        groups
            .entry((m.anchor_number, m.anchor_hash, m.state_root))
            .or_default()
            .push(i);
    }
    let mut best: Option<((u64, B256, B256), usize)> = None;
    for (k, v) in &groups {
        let n = v.len();
        if best.map(|(_, c)| n > c).unwrap_or(true) {
            best = Some((*k, n));
        }
    }
    let (key, votes) = best.expect("offers is not empty");
    if votes < need {
        if groups.len() > 1 {
            return Err(Error::Conflict);
        }
        return Err(Error::NoQuorum { have: votes, need });
    }
    let idx = groups[&key][0];
    let (url, m) = &offers[idx];
    Ok(picked(url, m, votes, false))
}

fn picked(url: &str, m: &ServeManifest, votes: usize, pinned: bool) -> Selected {
    Selected {
        provider: url.to_owned(),
        chain_id: m.chain_id,
        number: m.anchor_number,
        hash: m.anchor_hash,
        state_root: m.state_root,
        sha256: m.sha256.clone(),
        snapshot_url: snapshot_url(url),
        pinned,
        votes,
    }
}

#[derive(serde::Deserialize)]
struct PeersBody {
    providers: Vec<String>,
}

/// Fetch `{url}/manifest` (or `url` when it already names `/manifest`).
pub fn fetch_reply(url: &str, token: Option<&str>) -> Result<Reply, Error> {
    check_url(url)?;
    let manifest = if url.contains("/manifest") {
        url.to_owned()
    } else {
        format!("{}/manifest", url.trim_end_matches('/'))
    };
    let t = parse_target(&manifest, ["https", "http"], "/manifest").map_err(Error::Msg)?;
    let (mut s, _) =
        connect(&t, !t.tls, Duration::from_secs(10)).map_err(|e| Error::Msg(e.to_string()))?;
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xone\r\nAccept: application/json\r\nConnection: close\r\n",
        t.path,
        t.authority()
    );
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())
        .and_then(|_| s.flush())
        .map_err(|e| Error::Msg(e.to_string()))?;
    parse_http_reply(&read_reply(&mut s)?)
}

/// Largest checkpoint manifest reply read: a server that keeps sending is refused.
const MAX_REPLY: u64 = 64 * 1024 * 1024;

fn read_reply(r: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    r.take(MAX_REPLY + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::Msg(e.to_string()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_REPLY {
        return Err(Error::Msg(format!(
            "checkpoint reply above {MAX_REPLY} bytes"
        )));
    }
    Ok(buf)
}

fn parse_http_reply(buf: &[u8]) -> Result<Reply, Error> {
    let (status, body) = crate::fetch::reply_body(buf).map_err(Error::Msg)?;
    if status != 200 {
        return Err(Error::Unavailable);
    }
    let body = String::from_utf8_lossy(&body);
    let body = body.trim();
    if let Ok(m) = serde_json::from_str::<ServeManifest>(body) {
        return Ok(Reply::Manifest(m));
    }
    if let Ok(p) = serde_json::from_str::<PeersBody>(body) {
        if !p.providers.is_empty() {
            return Ok(Reply::Peers(p.providers));
        }
    }
    Ok(Reply::Health)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot_serve::{canonical, sign, VERSION};

    /// the reply read stops above MAX_REPLY bytes.
    #[test]
    fn a_reply_above_the_cap_is_refused() {
        let mut big = std::io::repeat(b'x');
        assert!(matches!(read_reply(&mut big), Err(Error::Msg(m)) if m.contains("above")));
        let mut small: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{}";
        assert_eq!(read_reply(&mut small).ok().map(|b| b.len()), Some(21));
    }

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn man(hash: B256, sig: &str) -> ServeManifest {
        ServeManifest {
            version: VERSION.into(),
            chain_id: 51,
            anchor_number: 100,
            anchor_hash: hash,
            state_root: h(2),
            sha256: "ab".repeat(32),
            keccak: h(3),
            bytes: 1,
            pins: vec![],
            signature: sig.into(),
        }
    }

    fn signed(hash: B256, token: &str) -> ServeManifest {
        let mut m = man(hash, "");
        m.signature = sign(token, &canonical(&m));
        m
    }

    fn sel(policy: Policy, map: Vec<(&str, Result<Reply, Error>)>) -> Result<Selected, Error> {
        select(&policy, |u| {
            for (k, r) in &map {
                if *k == u {
                    return r.clone();
                }
            }
            Err(Error::Unavailable)
        })
    }

    fn allow(urls: &[&str]) -> Policy {
        Policy {
            providers: urls.iter().map(|s| (*s).to_owned()).collect(),
            pin: None,
            quorum: 0,
            discover: false,
            token: Some("tok".into()),
        }
    }

    #[test]
    fn unavailable_providers_are_reported() {
        let p = allow(&["https://a.example/snap", "https://b.example/snap"]);
        match sel(p, vec![]) {
            Err(Error::Unavailable) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn conflicting_anchors_are_refused() {
        let p = allow(&["https://a.example/snap", "https://b.example/snap"]);
        let a = signed(h(1), "tok");
        let b = signed(h(9), "tok");
        match sel(
            p,
            vec![
                ("https://a.example/snap", Ok(Reply::Manifest(a))),
                ("https://b.example/snap", Ok(Reply::Manifest(b))),
            ],
        ) {
            Err(Error::Conflict) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn quorum_of_signed_manifests_selects_the_anchor() {
        let mut p = allow(&[
            "https://a.example/snap",
            "https://b.example/snap",
            "https://c.example/snap",
        ]);
        p.quorum = 2;
        let a = signed(h(1), "tok");
        let b = signed(h(1), "tok");
        let c = signed(h(9), "tok");
        let s = sel(
            p,
            vec![
                ("https://a.example/snap", Ok(Reply::Manifest(a))),
                ("https://b.example/snap", Ok(Reply::Manifest(b))),
                ("https://c.example/snap", Ok(Reply::Manifest(c))),
            ],
        )
        .unwrap();
        assert_eq!(s.hash, h(1));
        assert_eq!(s.votes, 2);
        assert!(!s.pinned);
        assert!(
            s.snapshot_url == "https://a.example/snap/snapshot"
                || s.snapshot_url == "https://b.example/snap/snapshot",
            "{}",
            s.snapshot_url
        );
    }

    #[test]
    fn pinned_override_wins_even_when_others_disagree() {
        let mut p = allow(&[
            "https://a.example/snap",
            "https://b.example/snap",
            "https://c.example/snap",
        ]);
        p.pin = Some(h(9));
        let a = signed(h(1), "tok");
        let b = signed(h(1), "tok");
        let c = signed(h(9), "tok");
        let s = sel(
            p,
            vec![
                ("https://a.example/snap", Ok(Reply::Manifest(a))),
                ("https://b.example/snap", Ok(Reply::Manifest(b))),
                ("https://c.example/snap", Ok(Reply::Manifest(c))),
            ],
        )
        .unwrap();
        assert_eq!(s.hash, h(9));
        assert!(s.pinned);
        assert_eq!(s.provider, "https://c.example/snap");
    }

    #[test]
    fn pin_mismatch_is_refused() {
        let mut p = allow(&["https://a.example/snap"]);
        p.pin = Some(h(7));
        let a = signed(h(1), "tok");
        match sel(p, vec![("https://a.example/snap", Ok(Reply::Manifest(a)))]) {
            Err(Error::PinMismatch(x)) if x == h(7) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn https_is_required_for_non_loopback_providers() {
        let p = allow(&["http://example.com/snap"]);
        match sel(p, vec![]) {
            Err(Error::NotHttps(u)) => assert!(u.contains("example.com")),
            other => panic!("{other:?}"),
        }
        // loopback HTTP is allowed
        let p = allow(&["http://127.0.0.1:9/snap"]);
        match sel(p, vec![]) {
            Err(Error::Unavailable) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn health_alone_cannot_select_a_checkpoint() {
        let p = allow(&["https://a.example/snap", "https://b.example/snap"]);
        match sel(
            p,
            vec![
                ("https://a.example/snap", Ok(Reply::Health)),
                ("https://b.example/snap", Ok(Reply::Health)),
            ],
        ) {
            Err(Error::HealthOnly) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn discovery_is_off_by_default() {
        let mut p = allow(&["https://a.example/snap"]);
        p.quorum = 1;
        let mut queried = Vec::new();
        let r = select(&p, |u| {
            queried.push(u.to_owned());
            if u == "https://a.example/snap" {
                Ok(Reply::Peers(vec!["https://b.example/snap".into()]))
            } else {
                Ok(Reply::Manifest(signed(h(1), "tok")))
            }
        });
        assert!(matches!(r, Err(Error::HealthOnly)));
        assert_eq!(queried, vec!["https://a.example/snap".to_string()]);
        p.discover = true;
        queried.clear();
        let s = select(&p, |u| {
            queried.push(u.to_owned());
            if u == "https://a.example/snap" {
                Ok(Reply::Peers(vec!["https://b.example/snap".into()]))
            } else {
                Ok(Reply::Manifest(signed(h(1), "tok")))
            }
        })
        .unwrap();
        assert_eq!(s.hash, h(1));
        assert!(queried.contains(&"https://b.example/snap".to_string()));
    }

    #[test]
    fn unsigned_manifest_is_not_a_checkpoint() {
        let mut p = allow(&["https://a.example/snap"]);
        p.token = None;
        match sel(
            p,
            vec![("https://a.example/snap", Ok(Reply::Manifest(man(h(1), ""))))],
        ) {
            Err(Error::HealthOnly) => {}
            other => panic!("{other:?}"),
        }
    }

    fn http(head: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {head}\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn a_status_that_only_contains_200_is_not_a_reply() {
        let m = serde_json::to_string(&signed(h(1), "tok")).unwrap();
        assert!(matches!(
            parse_http_reply(&http("500 x200\r\nContent-Length: 1", &m)),
            Err(Error::Unavailable)
        ));
        assert!(matches!(
            parse_http_reply(&http("200 OK\r\nContent-Length: 1", &m)),
            Ok(Reply::Manifest(_))
        ));
    }

    #[test]
    fn a_chunked_manifest_of_several_chunks_parses() {
        let m = serde_json::to_string(&signed(h(1), "tok")).unwrap();
        let (a, b) = m.split_at(m.len() / 2);
        let body = format!("{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n", a.len(), b.len());
        match parse_http_reply(&http("200 OK\r\nTransfer-Encoding: chunked", &body)) {
            Ok(Reply::Manifest(got)) => assert_eq!(got.anchor_hash, h(1)),
            other => panic!("{other:?}"),
        }
        // a cut chunked body is a transport error, not a health reply
        let cut = format!("{:x}\r\n{a}", a.len() + 5);
        assert!(matches!(
            parse_http_reply(&http("200 OK\r\nTransfer-Encoding: chunked", &cut)),
            Err(Error::Msg(_))
        ));
    }

    #[test]
    fn health_and_a_failure_beside_a_skipped_peer_is_unavailable_not_health_only() {
        let mut p = allow(&["https://a.example/snap", "https://c.example/snap"]);
        p.discover = true;
        // a answers with a plaintext peer (skipped, not counted), c fails: health 1 + failed 1 < 3 seen
        let r = select(&p, |u| {
            if u == "https://a.example/snap" {
                Ok(Reply::Peers(vec!["http://b.example/snap".into()]))
            } else {
                Err(Error::Unavailable)
            }
        });
        assert!(matches!(r, Err(Error::Unavailable)), "{r:?}");
    }
}
