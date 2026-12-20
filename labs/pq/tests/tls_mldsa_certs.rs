//! ML-DSA-65 and ML-DSA-87 certificates (RFC 9881) on the custody listener and the remote signer
//! client, under `Policy::Compatible` and `Policy::PqOnly`, plus a client certificate from another
//! CA. Lab only: the shipping crates are not changed and are not told to prefer these algorithms.
//!
//! Run: `cargo test -p pq-lab --features tls-mldsa --test tls_mldsa_certs -- --nocapture`.
//! Fixtures: `testdata/tls-mldsa/` (README has the commands that made them). The test prints one
//! line per case with the negotiated version and group, the scheme, and the chain DER sizes.
//!
//! rustls 0.23.46 does not expose the `CertificateVerify` scheme after a handshake. The scheme is
//! therefore derived from the certificate key type: draft-ietf-tls-mldsa-06 ties `mldsa65`
//! (0x0905) and `mldsa87` (0x0906) to the key of that parameter set, so a completed handshake
//! with that key used that scheme.
#![cfg(feature = "tls-mldsa")]

use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use xone_primitives::Domain;
use xone_signer::custody::{serve_tls, tls_server_config, Custody, SoftKey};
use xone_signer::remote::{
    FencingToken, HttpRemoteSigner, Policy, RemoteSigner, SignRequest, TlsOptions,
};

/// DER of `id-ml-dsa-65` and `id-ml-dsa-87` (2.16.840.1.101.3.4.3.18 and .19), RFC 9881 section 2.
const OID_65: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];
const OID_87: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

struct Set {
    dir: &'static str,
    name: &'static str,
    oid: [u8; 11],
    scheme: u16,
    /// DER bytes of the committed leaf and CA certificates (fixtures are fixed, so these are too).
    server_der: usize,
    client_der: usize,
    ca_der: usize,
}

const SETS: [Set; 2] = [
    Set {
        dir: "mldsa65",
        name: "ML-DSA-65",
        oid: OID_65,
        scheme: 0x0905,
        server_der: 5_604,
        client_der: 5_574,
        ca_der: 5_521,
    },
    Set {
        dir: "mldsa87",
        name: "ML-DSA-87",
        oid: OID_87,
        scheme: 0x0906,
        server_der: 7_562,
        client_der: 7_532,
        ca_der: 7_480,
    },
];

/// The fixtures copied to a private directory, with the 0600 key files the loaders insist on.
fn stage(set: &Set, root: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/tls-mldsa")
        .join(set.dir);
    let dst = root.join(set.dir);
    std::fs::create_dir_all(&dst).unwrap();
    for f in std::fs::read_dir(&src).unwrap() {
        let f = f.unwrap();
        let to = dst.join(f.file_name());
        std::fs::copy(f.path(), &to).unwrap();
        let mode = if to.extension().is_some_and(|e| e == "key") {
            0o600
        } else {
            0o644
        };
        std::fs::set_permissions(&to, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    }
    dst
}

fn der_len(pem: &Path) -> usize {
    CertificateDer::pem_file_iter(pem)
        .unwrap()
        .map(|c| c.unwrap().len())
        .sum()
}

/// How often `needle` occurs in `hay`. An ML-DSA certificate signed by an ML-DSA CA carries its
/// OID three times (the inner and outer signature algorithm and the public key algorithm); a
/// classical key under an ML-DSA CA carries it twice, so a count of three means key and signature.
fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

struct Server {
    url: String,
    port: u16,
    address: Address,
}

fn start(dir: &Path, state: &Path, policy: Policy) -> Server {
    let key_file = state.join("custody.hex");
    std::fs::write(&key_file, format!("{}\n", "11".repeat(32))).unwrap();
    std::fs::set_permissions(
        &key_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let backend = SoftKey::open(&key_file, 51).unwrap();
    let address = xone_signer::custody::KeyBackend::address(&backend);
    let custody = Arc::new(Custody::open(backend, state.join("fence")).unwrap());
    let cfg = tls_server_config(
        &dir.join("server.pem"),
        &dir.join("server.key"),
        &dir.join("ca.pem"),
        policy,
    )
    .expect("the custody listener loads an ML-DSA certificate, key and client CA");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || serve_tls(custody, l, Some(cfg)));
    Server {
        url: format!("https://127.0.0.1:{port}/v1/sign"),
        port,
        address,
    }
}

fn client(srv: &Server, dir: &Path, leaf: &str, policy: Policy) -> HttpRemoteSigner {
    HttpRemoteSigner::with_tls(
        &srv.url,
        Duration::from_secs(5),
        0,
        Some(srv.address),
        &TlsOptions {
            ca_path: Some(dir.join("ca.pem")),
            cert_path: Some(dir.join(format!("{leaf}.pem"))),
            key_path: Some(dir.join(format!("{leaf}.key"))),
            policy,
            ..TlsOptions::default()
        },
    )
    .expect("the remote signer client loads an ML-DSA certificate, key and CA")
}

/// One handshake with a bare rustls client built by the same policy builder, to read what the
/// session negotiated and the chain the server sent.
fn probe(srv: &Server, dir: &Path, policy: Policy) -> (String, String, Vec<usize>) {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(dir.join("ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let certs: Vec<_> = CertificateDer::pem_file_iter(dir.join("client.pem"))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("client.key")).unwrap();
    let cfg = xone_tls::client_builder(policy)
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).unwrap();
    }
    let sizes = conn
        .peer_certificates()
        .unwrap()
        .iter()
        .map(|c| c.len())
        .collect();
    let version = format!("{:?}", conn.protocol_version().unwrap());
    let group = format!("{:?}", conn.negotiated_key_exchange_group().unwrap().name());
    conn.send_close_notify();
    let _ = conn.complete_io(&mut tcp);
    let _ = tcp.flush();
    (version, group, sizes)
}

#[test]
fn ml_dsa_certificates_complete_mutual_tls_and_a_foreign_ca_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let sign = SignRequest {
        domain: Domain::VoteV2,
        digest: B256::repeat_byte(7),
        fence: FencingToken(1),
    };
    for set in &SETS {
        let dir = stage(set, root.path());
        // The fixtures are what the README says: ML-DSA keys and signatures, all four certificates.
        for f in ["ca", "server", "client", "bad-ca", "bad-client"] {
            let der: Vec<u8> = CertificateDer::pem_file_iter(dir.join(format!("{f}.pem")))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .to_vec();
            assert_eq!(
                count(&der, &set.oid),
                3,
                "{} {f}: key and signature are not both {}",
                set.name,
                set.name
            );
        }
        assert_eq!(der_len(&dir.join("server.pem")), set.server_der);
        assert_eq!(der_len(&dir.join("client.pem")), set.client_der);
        assert_eq!(der_len(&dir.join("ca.pem")), set.ca_der);

        for (label, policy) in [
            ("Compatible", Policy::Compatible),
            ("PqOnly", Policy::PqOnly),
        ] {
            let state = tempfile::tempdir().unwrap();
            let srv = start(&dir, state.path(), policy);
            let ok = client(&srv, &dir, "client", policy);
            ok.health().unwrap();
            assert_eq!(ok.verify_holder().unwrap(), srv.address);
            ok.sign(&sign).unwrap();

            let (version, group, sizes) = probe(&srv, &dir, policy);
            assert_eq!(version, "TLSv1_3");
            assert_eq!(group, "X25519MLKEM768");
            assert_eq!(sizes, vec![set.server_der], "server sends its leaf only");
            println!(
                "tls-mldsa {} {label}: {version} {group} scheme mldsa 0x{:04x} (derived from the key) \
                 server chain DER {} B, client chain DER {} B, CA DER {} B",
                set.name,
                set.scheme,
                sizes.iter().sum::<usize>(),
                set.client_der,
                set.ca_der
            );

            // A client certificate from another ML-DSA CA: the listener refuses it.
            let wrong = client(&srv, &dir, "bad-client", policy);
            assert!(
                wrong.health().is_err(),
                "{} {label}: wrong CA accepted",
                set.name
            );
            assert!(wrong.sign(&sign).is_err());
            // The right client still works afterwards.
            ok.health().unwrap();
        }
    }
}
