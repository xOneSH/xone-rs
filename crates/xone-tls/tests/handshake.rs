//! Handshake sweep: every `Policy` on one side against every group subset and version set of
//! the other side (4 x 31 x 3 = 372 inputs per direction). The expected result is computed from
//! the two offers; a handshake connects if and only if one version, one group usable at that
//! version and one cipher suite are shared. A config that rustls refuses to build is its own
//! outcome, not a handshake.

#![expect(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report

use std::sync::Arc;

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    version::{TLS12, TLS13},
    ClientConfig, ClientConnection, ConfigBuilder, DigitallySignedStruct, NamedGroup,
    ProtocolVersion, ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion,
    WantsVerifier,
};
use xone_tls::{client_builder, server_builder, Policy};

const POLICIES: [Policy; 4] = [
    Policy::Compatible,
    Policy::Tls13,
    Policy::PqOnly,
    Policy::Mlkem1024,
];
const VERSION_SETS: [&[&SupportedProtocolVersion]; 3] = [&[&TLS13], &[&TLS12], &[&TLS13, &TLS12]];

/// What one side offers.
struct Offer {
    groups: Vec<NamedGroup>,
    versions: Vec<ProtocolVersion>,
    suites: Vec<rustls::CipherSuite>,
}

fn offer_of(p: &CryptoProvider, versions: &[&'static SupportedProtocolVersion]) -> Offer {
    Offer {
        groups: p.kx_groups.iter().map(|g| g.name()).collect(),
        versions: versions.iter().map(|v| v.version).collect(),
        suites: p.cipher_suites.iter().map(|s| s.suite()).collect(),
    }
}

/// The 5 groups: the 4 defaults and `MLKEM1024`, which rustls lists in its full set only.
fn all_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    let mut g = aws_lc_rs::default_provider().kx_groups;
    g.push(aws_lc_rs::kx_group::MLKEM1024);
    assert_eq!(g.len(), 5);
    g
}

/// The default provider, narrowed to the groups of `mask` (1..32).
fn subset_provider(mask: u32) -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = all_groups()
        .into_iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, g)| g)
        .collect();
    p
}

/// Hybrid and stand-alone ML-KEM groups exist for TLS 1.3 only.
fn usable_at(g: NamedGroup, v: ProtocolVersion) -> bool {
    v == ProtocolVersion::TLSv1_3
        || !matches!(g, NamedGroup::X25519MLKEM768 | NamedGroup::MLKEM1024)
}

/// The suite is a TLS 1.3 suite or a TLS 1.2 suite; rustls names them apart.
fn suite_version(s: rustls::CipherSuite) -> ProtocolVersion {
    if format!("{s:?}").starts_with("TLS13_") {
        ProtocolVersion::TLSv1_3
    } else {
        ProtocolVersion::TLSv1_2
    }
}

/// Whether the two offers share a version, a group usable at it and a suite for it, and the
/// groups that could be negotiated.
fn expected(a: &Offer, b: &Offer) -> bool {
    a.versions
        .iter()
        .filter(|v| b.versions.contains(v))
        .any(|&v| {
            let group = a
                .groups
                .iter()
                .any(|&g| b.groups.contains(&g) && usable_at(g, v));
            let suite = a
                .suites
                .iter()
                .any(|&s| suite_version(s) == v && b.suites.contains(&s));
            group && suite
        })
}

#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);
impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A self-signed P-384 certificate and its key, minted once with the `openssl` command.
fn identity() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    static ID: std::sync::OnceLock<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> =
        std::sync::OnceLock::new();
    let (c, k) = ID.get_or_init(mint);
    (c.clone(), k.clone_key())
}

fn mint() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let dir = std::env::temp_dir().join(format!("xone-tls-sweep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (c, k) = (dir.join("c.pem"), dir.join("k.pem"));
    let out = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
        ])
        .args(["-days", "1", "-nodes", "-subj", "/CN=localhost", "-keyout"])
        .arg(&k)
        .arg("-out")
        .arg(&c)
        .output()
        .expect("openssl");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let certs = CertificateDer::pem_file_iter(&c)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(&k).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (certs, key)
}

/// Runs one in-memory handshake. Returns the negotiated group, or the first error.
fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Result<NamedGroup, String> {
    let mut c = ClientConnection::new(client, "localhost".try_into().unwrap())
        .map_err(|e| e.to_string())?;
    let mut s = ServerConnection::new(server).map_err(|e| e.to_string())?;
    for _ in 0..16 {
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(c.negotiated_key_exchange_group().unwrap().name());
        }
        let mut buf = Vec::new();
        c.write_tls(&mut buf).map_err(|e| e.to_string())?;
        if !buf.is_empty() {
            s.read_tls(&mut buf.as_slice()).map_err(|e| e.to_string())?;
            s.process_new_packets().map_err(|e| e.to_string())?;
        }
        let mut buf = Vec::new();
        s.write_tls(&mut buf).map_err(|e| e.to_string())?;
        if !buf.is_empty() {
            c.read_tls(&mut buf.as_slice()).map_err(|e| e.to_string())?;
            c.process_new_packets().map_err(|e| e.to_string())?;
        }
    }
    Err("handshake did not finish".into())
}

fn client_config(
    b: ConfigBuilder<ClientConfig, WantsVerifier>,
    p: Arc<CryptoProvider>,
) -> ClientConfig {
    b.dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(p)))
        .with_no_client_auth()
}

/// Checks one handshake against the oracle. `strict` lists the sides whose policy is strict.
fn check(
    what: &str,
    client: &Offer,
    server: &Offer,
    got: Result<NamedGroup, String>,
    strict: &[Policy],
) {
    let want = expected(client, server);
    match got {
        Ok(g) => {
            assert!(want, "{what}: connected, the oracle says it cannot");
            assert!(
                client.groups.contains(&g) && server.groups.contains(&g),
                "{what}: {g:?}"
            );
            if strict
                .iter()
                .any(|p| matches!(p, Policy::PqOnly | Policy::Mlkem1024))
            {
                assert!(
                    !matches!(
                        g,
                        NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1
                    ),
                    "{what}: a strict side negotiated {g:?}"
                );
            }
        }
        Err(e) => assert!(!want, "{what}: refused ({e}), the oracle says it connects"),
    }
}

#[test]
fn every_server_policy_against_every_client_offer() {
    let (certs, key) = identity();
    let (mut ran, mut unbuildable) = (0, 0);
    for sp in POLICIES {
        let server = Arc::new(
            server_builder(sp)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key.clone_key())
                .unwrap(),
        );
        let so = offer_of(&sp.provider(), sp.versions());
        for mask in 1..32 {
            for vs in VERSION_SETS {
                let p = Arc::new(subset_provider(mask));
                let co = offer_of(&p, vs);
                let Ok(b) =
                    ClientConfig::builder_with_provider(p.clone()).with_protocol_versions(vs)
                else {
                    unbuildable += 1;
                    continue;
                };
                let client = Arc::new(client_config(b, p));
                let what = format!("server {sp:?}, client groups {mask:05b}, versions {vs:?}");
                check(&what, &co, &so, handshake(client, server.clone()), &[sp]);
                ran += 1;
            }
        }
    }
    assert_eq!(ran + unbuildable, 4 * 31 * 3);
    assert!(ran > 0);
}

#[test]
fn every_client_policy_against_every_server_offer() {
    let (certs, key) = identity();
    let (mut ran, mut unbuildable) = (0, 0);
    for cp in POLICIES {
        let p = Arc::new(cp.provider());
        let client = Arc::new(client_config(client_builder(cp).unwrap(), p.clone()));
        let co = offer_of(&p, cp.versions());
        for mask in 1..32 {
            for vs in VERSION_SETS {
                let sp = Arc::new(subset_provider(mask));
                let so = offer_of(&sp, vs);
                let built = ServerConfig::builder_with_provider(sp)
                    .with_protocol_versions(vs)
                    .map(|b| {
                        b.with_no_client_auth()
                            .with_single_cert(certs.clone(), key.clone_key())
                    });
                let Ok(Ok(server)) = built else {
                    unbuildable += 1;
                    continue;
                };
                let what = format!("client {cp:?}, server groups {mask:05b}, versions {vs:?}");
                check(
                    &what,
                    &co,
                    &so,
                    handshake(client.clone(), Arc::new(server)),
                    &[cp],
                );
                ran += 1;
            }
        }
    }
    assert_eq!(ran + unbuildable, 4 * 31 * 3);
    assert!(ran > 0);
}
