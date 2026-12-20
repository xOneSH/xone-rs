//! Lab only: the proposed PQ remote-signer envelope (`docs/pq/keystore.md`, "PQ remote signer
//! envelope: proposal") as a client and a software custody stub. Nothing here is a shipping
//! surface: `xone-signer` and `xone-custody` accept algorithm 1 only, and no PQ id is active.
//!
//! The request carries the full framed preimage `M'` (`hybrid_message`), never a digest. The
//! signer runs pure ML-DSA-65 over `M'` with an empty FIPS 204 context. The fence rule is the
//! v1 rule: a lower token than one already seen is refused with HTTP 409, and the highest token
//! is persisted before the key is used.

use alloy_primitives::hex;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use serde_json::{json, Value};
use std::sync::Mutex;
use xone_primitives::{AlgorithmId, Domain, HYBRID_LABEL};

/// The envelope `algorithm` value of the reserved ML-DSA-65 id (`0x0002`).
pub const ALG_ML_DSA_65: u16 = 0x0002;
/// Largest `message` the stub signs (the AWS KMS RAW limit recorded in the HSM survey).
pub const MAX_MESSAGE: usize = 4096;
/// The request cap of the reference custody service (`docs/ops/remote-signer.md`).
pub const MAX_REQUEST: usize = 16 * 1024;
/// Domains the stub signs: a PQ vote or timeout signature, nothing else.
pub const ALLOWED: [Domain; 2] = [Domain::VoteV2, Domain::TimeoutV2];

/// What the stub did, in order. `Persist(n)` before `Sign` is the persist-before-sign rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Persist(u64),
    Sign,
}

/// Software ML-DSA-65 custody stub: one key, one fence, one lock.
pub struct LabCustody {
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
    state: Mutex<(u64, Vec<Event>)>,
}

fn err(code: &str) -> (u16, String) {
    (400, json!({ "error": code }).to_string())
}

impl LabCustody {
    pub fn new(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            sk,
            pk: pk.into_bytes().to_vec(),
            state: Mutex::new((0, Vec::new())),
        }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    pub fn events(&self) -> Vec<Event> {
        self.state.lock().unwrap().1.clone()
    }

    pub fn handle(&self, method: &str, path: &str, body: &[u8]) -> (u16, String) {
        match (method, path) {
            ("GET", "/v1/publicKeys") => (
                200,
                json!([{ "algorithm": ALG_ML_DSA_65, "publicKey": hex::encode_prefixed(&self.pk) }])
                    .to_string(),
            ),
            ("POST", "/v1/sign") => self.sign(body),
            _ => (404, json!({ "error": "not_found" }).to_string()),
        }
    }

    fn sign(&self, body: &[u8]) -> (u16, String) {
        if body.len() > MAX_REQUEST {
            return (413, json!({ "error": "request_too_large" }).to_string());
        }
        let Ok(Value::Object(env)) = serde_json::from_slice::<Value>(body) else {
            return err("bad_envelope");
        };
        // Exactly these fields; `ctx` is the one extra name, refused unless empty.
        for k in env.keys() {
            if !["version", "algorithm", "domain", "message", "fence", "ctx"].contains(&k.as_str())
            {
                return err("bad_envelope");
            }
        }
        if let Some(ctx) = env.get("ctx") {
            if ctx.as_str().is_none_or(|s| s != "0x" && !s.is_empty()) {
                return err("ctx_not_empty");
            }
        }
        if env.get("version").and_then(Value::as_u64) != Some(1)
            || env.get("algorithm").and_then(Value::as_u64) != Some(u64::from(ALG_ML_DSA_65))
        {
            return err("unsupported_version_or_algorithm");
        }
        let Some(domain) = env
            .get("domain")
            .and_then(Value::as_str)
            .and_then(|t| Domain::ALL.iter().copied().find(|d| d.tag() == t))
        else {
            return err("unknown_domain");
        };
        if !ALLOWED.contains(&domain) {
            return (403, json!({ "error": "domain_not_allowed" }).to_string());
        }
        let Some(message) = env
            .get("message")
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok())
        else {
            return err("bad_message");
        };
        if message.len() > MAX_MESSAGE {
            return err("message_too_large");
        }
        // The frame must be an `M'` of this domain for the pair (secp256k1, ML-DSA-65): the stub
        // never signs bytes that are not a framed preimage.
        let Some(rest) = message.strip_prefix(HYBRID_LABEL) else {
            return err("not_a_framed_message");
        };
        let tag = domain.tag().as_bytes();
        let want = [
            &AlgorithmId::Secp256k1Keccak.id().to_be_bytes()[..],
            &ALG_ML_DSA_65.to_be_bytes()[..],
            &[u8::try_from(tag.len()).unwrap_or(u8::MAX)][..],
            tag,
        ]
        .concat();
        if rest.len() <= want.len() || !rest.starts_with(&want) {
            return err("domain_mismatch");
        }
        let Some(fence) = env.get("fence").and_then(Value::as_u64) else {
            return err("bad_envelope");
        };
        let mut st = self.state.lock().unwrap();
        if fence < st.0 {
            return (
                409,
                json!({ "error": "stale_fence", "presented": fence, "current": st.0 }).to_string(),
            );
        }
        if fence > st.0 {
            // Lab stub: the highest token is kept in memory only. A real service writes it to a
            // file and fsyncs before the key is used (as `xone-custody` does for algorithm 1); here
            // the event log only records the order, and a restart of the stub forgets the fence.
            st.1.push(Event::Persist(fence));
            st.0 = fence;
        }
        let Ok(sig) = self.sk.try_sign(&message, &[]) else {
            return (500, json!({ "error": "backend_failed" }).to_string());
        };
        st.1.push(Event::Sign);
        (
            200,
            json!({
                "version": 1,
                "algorithm": ALG_ML_DSA_65,
                "domain": domain.tag(),
                "message": hex::encode_prefixed(&message),
                "signature": hex::encode_prefixed(sig),
            })
            .to_string(),
        )
    }
}

/// Why the lab client refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    StaleFence { presented: u64, current: u64 },
    Http(u16, String),
    Protocol(&'static str),
}

/// A transport is `(method, path, body) -> (status, body)`; a test can tamper with it.
pub type Transport<'a> = &'a mut dyn FnMut(&str, &str, &[u8]) -> (u16, String);

/// The request body of the proposal.
pub fn request(domain: Domain, m_prime: &[u8], fence: u64) -> String {
    json!({
        "version": 1,
        "algorithm": ALG_ML_DSA_65,
        "domain": domain.tag(),
        "message": hex::encode_prefixed(m_prime),
        "fence": fence,
    })
    .to_string()
}

/// `GET /v1/publicKeys`: the `{algorithm, publicKey}` entry of algorithm 2.
pub fn public_key(t: Transport) -> Result<Vec<u8>, Refusal> {
    let (st, body) = t("GET", "/v1/publicKeys", b"");
    if st != 200 {
        return Err(Refusal::Http(st, body));
    }
    let v: Value = serde_json::from_str(&body).map_err(|_| Refusal::Protocol("keys json"))?;
    // The list may hold the algorithm 1 entry beside the PQ one: take the unique algorithm 2 entry.
    let mut pq = v
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|e| e.get("algorithm").and_then(Value::as_u64) == Some(u64::from(ALG_ML_DSA_65)));
    let (Some(e), None) = (pq.next(), pq.next()) else {
        return Err(Refusal::Protocol("expected one algorithm 2 key"));
    };
    e.get("publicKey")
        .and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .ok_or(Refusal::Protocol("key hex"))
}

/// Sign `m_prime` for `domain`. The reply must echo version, algorithm, domain and message
/// unchanged, and its signature must verify over `m_prime` (empty ctx) under `pk`.
pub fn sign(
    t: Transport,
    pk: &[u8],
    domain: Domain,
    m_prime: &[u8],
    fence: u64,
) -> Result<Vec<u8>, Refusal> {
    let (st, body) = t(
        "POST",
        "/v1/sign",
        request(domain, m_prime, fence).as_bytes(),
    );
    if st == 409 {
        let v: Value = serde_json::from_str(&body).map_err(|_| Refusal::Protocol("409 body"))?;
        return match (
            v["error"].as_str(),
            v["presented"].as_u64(),
            v["current"].as_u64(),
        ) {
            (Some("stale_fence"), Some(presented), Some(current)) => {
                Err(Refusal::StaleFence { presented, current })
            }
            _ => Err(Refusal::Protocol("409 is not a stale_fence")),
        };
    }
    if st != 200 {
        return Err(Refusal::Http(st, body));
    }
    let v: Value = serde_json::from_str(&body).map_err(|_| Refusal::Protocol("reply json"))?;
    if v["version"] != 1 || v["algorithm"] != ALG_ML_DSA_65 || v["domain"] != domain.tag() {
        return Err(Refusal::Protocol("echo of version, algorithm or domain"));
    }
    if v["message"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .as_deref()
        != Some(m_prime)
    {
        return Err(Refusal::Protocol("echo of message"));
    }
    let sig = v["signature"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .ok_or(Refusal::Protocol("signature hex"))?;
    let pkb: [u8; ml_dsa_65::PK_LEN] = pk.try_into().map_err(|_| Refusal::Protocol("pk length"))?;
    let sigb: &[u8; ml_dsa_65::SIG_LEN] = sig
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::Protocol("signature length"))?;
    let ok = ml_dsa_65::PublicKey::try_from_bytes(pkb).is_ok_and(|p| p.verify(m_prime, sigb, &[]));
    if !ok {
        return Err(Refusal::Protocol("signature does not verify"));
    }
    Ok(sig)
}
