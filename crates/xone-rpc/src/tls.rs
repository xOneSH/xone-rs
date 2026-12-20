//! Native TLS for HTTP and WebSocket RPC. Certificates are loaded from PEM files
//! at start; an invalid cert or key refuses the listener and never logs secret material.

use std::{fs, path::Path, sync::Arc};

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore,
};
// PEM decoding uses rustls-pki-types' PemObject trait.
pub use tokio_rustls::TlsAcceptor;

/// The TLS versions and key exchange groups an RPC listener accepts, from
/// `--rpc.tls.policy`: the shared policy of every rustls endpoint (`xone-tls`).
pub use xone_tls::Policy;

/// Logs the negotiated group of an accepted connection (debug), and once per process at warn when
/// it was not `X25519MLKEM768`.
fn report_accepted<IO>(s: &tokio_rustls::server::TlsStream<IO>) {
    static ONCE: xone_tls::WarnOnce = xone_tls::WarnOnce::new(false);
    xone_tls::report("rpc listener", &ONCE, s.get_ref().1);
}

/// The RPC listeners' failed handshakes, shared by HTTP, WS and the combined listener.
static REFUSED: xone_tls::Refusals = xone_tls::Refusals::new();

fn refused(e: &std::io::Error) {
    REFUSED.report("rpc listener", e, xone_tls::monotonic_s());
}

/// The TLS handshake of an RPC listener under the request-head deadline; a failure is logged with
/// [`xone_tls::Refusals`] and gives `None`.
pub(crate) async fn accept<IO>(
    acc: &tokio_rustls::TlsAcceptor,
    stream: IO,
    deadline: std::time::Duration,
) -> Option<tokio_rustls::server::TlsStream<IO>>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match tokio::time::timeout(deadline, acc.accept(stream)).await {
        Ok(Ok(s)) => {
            report_accepted(&s);
            Some(s)
        }
        Ok(Err(e)) => {
            refused(&e);
            None
        }
        Err(elapsed) => {
            let e = std::io::Error::new(std::io::ErrorKind::TimedOut, elapsed);
            refused(&e);
            None
        }
    }
}

/// Builds a TLS acceptor from PEM files with the default [`Policy`]. `client_ca` when set
/// requires a client certificate issued by that CA (mTLS). Failures name the path and never
/// include file contents.
pub fn acceptor(cert: &Path, key: &Path, client_ca: Option<&Path>) -> Result<TlsAcceptor, String> {
    acceptor_with(cert, key, client_ca, Policy::default())
}

/// [`acceptor`] under an explicit [`Policy`].
pub fn acceptor_with(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
    policy: Policy,
) -> Result<TlsAcceptor, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let builder = xone_tls::server_builder(policy).map_err(|e| format!("tls: {e}"))?;
    let cfg = if let Some(ca) = client_ca {
        let mut roots = RootCertStore::empty();
        for c in load_certs(ca)? {
            roots
                .add(c)
                .map_err(|_| format!("tls client CA {}: invalid certificate", ca.display()))?;
        }
        if roots.is_empty() {
            return Err(format!("tls client CA {}: no certificates", ca.display()));
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| format!("tls client CA {}: {e}", ca.display()))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|_| "tls: certificate and key were refused".to_string())?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| "tls: certificate and key were refused".to_string())?
    };
    static STAND_ALONE: xone_tls::WarnOnce = xone_tls::WarnOnce::new(false);
    xone_tls::warn_stand_alone("rpc listener", &STAND_ALONE, policy);
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Requires both the cert and the key, or neither. When both are set the files are loaded
/// so an invalid key prevents readiness.
pub fn optional_acceptor(
    cert: Option<&Path>,
    key: Option<&Path>,
    client_ca: Option<&Path>,
    policy: Policy,
) -> Result<Option<TlsAcceptor>, String> {
    match (cert, key, client_ca) {
        (None, None, None) => Ok(None),
        (None, None, Some(ca)) => Err(format!(
            "tls client CA {} requires --http.tls.cert and --http.tls.key (or the ws flags)",
            ca.display()
        )),
        (Some(_), None, _) => Err("tls: a certificate file requires a private key file".into()),
        (None, Some(_), _) => Err("tls: a private key file requires a certificate file".into()),
        (Some(c), Some(k), ca) => acceptor_with(c, k, ca, policy).map(Some),
    }
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let data = fs::read(path).map_err(|e| format!("tls cert {}: {e}", path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&data)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("tls cert {}: invalid PEM certificate", path.display()))?;
    if certs.is_empty() {
        return Err(format!("tls cert {}: no certificates", path.display()));
    }
    Ok(certs)
}

/// Group or world access to a private key file.
fn too_open(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// The key is read through one handle: a file that is not regular or is over 1 MiB is refused,
/// and a mode wider than 0600 is logged (a warning, not a refusal: a key shared with a TLS group
/// is common on hosts that issue certificates).
fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    let err = |e: std::io::Error| format!("tls key {}: {e}", path.display());
    let file = fs::File::open(path).map_err(err)?;
    let md = file.metadata().map_err(err)?;
    if !md.is_file() || md.len() > 1 << 20 {
        return Err(format!(
            "tls key {}: not a regular file, or larger than 1 MiB",
            path.display()
        ));
    }
    let mode = md.permissions().mode() & 0o7777;
    if too_open(mode) {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{mode:o}"),
            "TLS private key file is readable by group or others; use mode 0600"
        );
    }
    let mut data = Vec::new();
    file.take((1 << 20) + 1)
        .read_to_end(&mut data)
        .map_err(err)?;
    PrivateKeyDer::from_pem_slice(&data)
        .map_err(|_| format!("tls key {}: invalid PEM private key", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{acceptor, acceptor_with, optional_acceptor, Policy};
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
    };

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-rpc-tls-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A self-signed certificate. The default key type is P-384 (ECDSA), the type X Money's
    /// public endpoints use; `make_cert_of` covers RSA, P-256 and a SEC1-encoded P-384 key.
    fn make_cert(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        make_cert_of(dir, name, Key::P384)
    }

    #[derive(Clone, Copy, Debug)]
    enum Key {
        P384,
        P384Sec1,
        P256,
        Rsa2048,
    }

    fn openssl(args: &[&std::ffi::OsStr]) {
        let out = Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn make_cert_of(dir: &Path, name: &str, kind: Key) -> (PathBuf, PathBuf) {
        let cert = dir.join(format!("{name}.crt"));
        let key = dir.join(format!("{name}.key"));
        let os = |s: &'static str| std::ffi::OsStr::new(s);
        let tail = [
            os("-days"),
            os("1"),
            os("-nodes"),
            os("-subj"),
            os("/CN=localhost"),
            os("-out"),
            cert.as_os_str(),
        ];
        let newkey: &[&std::ffi::OsStr] = match kind {
            Key::P384 => &[
                os("-newkey"),
                os("ec"),
                os("-pkeyopt"),
                os("ec_paramgen_curve:P-384"),
            ],
            Key::P256 => &[
                os("-newkey"),
                os("ec"),
                os("-pkeyopt"),
                os("ec_paramgen_curve:P-256"),
            ],
            Key::Rsa2048 => &[os("-newkey"), os("rsa:2048")],
            Key::P384Sec1 => {
                openssl(&[
                    os("ecparam"),
                    os("-name"),
                    os("secp384r1"),
                    os("-genkey"),
                    os("-noout"),
                    os("-out"),
                    key.as_os_str(),
                ]);
                &[os("-key")]
            }
        };
        let mut args = vec![os("req"), os("-x509")];
        args.extend_from_slice(newkey);
        if !matches!(kind, Key::P384Sec1) {
            args.push(os("-keyout"));
        }
        args.push(key.as_os_str());
        args.extend_from_slice(&tail);
        openssl(&args);
        if matches!(kind, Key::P384Sec1) {
            let pem = fs::read_to_string(&key).unwrap();
            assert!(pem.contains("BEGIN EC PRIVATE KEY"), "expected a SEC1 key");
        }
        (cert, key)
    }

    /// a key wider than 0600 is flagged but still loads; a directory or an
    /// oversized file is refused.
    #[test]
    fn a_wide_key_mode_is_flagged_and_a_non_file_or_oversized_key_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        assert!(super::too_open(0o640) && super::too_open(0o604) && !super::too_open(0o600));
        let d = scratch("mode");
        let (c, k) = make_cert(&d, "mode");
        fs::set_permissions(&k, fs::Permissions::from_mode(0o640)).unwrap();
        acceptor(&c, &k, None).unwrap();
        assert!(matches!(acceptor(&c, &d, None), Err(e) if e.contains("not a regular file")));
        let big = d.join("big.key");
        fs::write(&big, vec![b'x'; (1 << 20) + 1]).unwrap();
        assert!(matches!(acceptor(&c, &big, None), Err(e) if e.contains("larger than 1 MiB")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn valid_cert_and_key_build_an_acceptor() {
        let d = scratch("ok");
        let (c, k) = make_cert(&d, "ok");
        acceptor(&c, &k, None).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn invalid_key_fails_closed_and_the_error_omits_secret_material() {
        let d = scratch("bad");
        let (c, _) = make_cert(&d, "bad");
        let k = d.join("junk.key");
        let pem = "-----BEGIN PRIVATE KEY-----\nNOTAKEYSECRETMATERIAL\n-----END PRIVATE KEY-----\n";
        fs::write(&k, pem).unwrap();
        let err = acceptor(&c, &k, None).err().expect("must fail");
        assert!(!err.contains("NOTAKEYSECRETMATERIAL"), "{err}");
        assert!(!err.contains("BEGIN PRIVATE KEY"), "{err}");
        assert!(
            err.contains("invalid PEM private key") || err.contains("refused"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// Trusts any certificate; the test checks the key exchange group, not the chain.
    #[derive(Debug)]
    struct AnyCert(std::sync::Arc<rustls::crypto::CryptoProvider>);
    impl rustls::client::danger::ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Handshakes an in-memory client against the listener's own config. Returns the group and
    /// version, or the first handshake error on either side.
    fn handshake(
        acc: &super::TlsAcceptor,
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<(rustls::NamedGroup, rustls::ProtocolVersion), rustls::Error> {
        let provider = std::sync::Arc::new(provider);
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        let mut c = rustls::ClientConnection::new(
            std::sync::Arc::new(cfg),
            "localhost".try_into().unwrap(),
        )
        .unwrap();
        let mut s = rustls::ServerConnection::new(acc.config().clone()).unwrap();
        let mut rounds = 0;
        while c.is_handshaking() || s.is_handshaking() {
            rounds += 1;
            assert!(rounds < 16, "handshake did not finish");
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets()?;
            }
        }
        Ok((
            c.negotiated_key_exchange_group().unwrap().name(),
            c.protocol_version().unwrap(),
        ))
    }

    fn negotiated_group(
        acc: &super::TlsAcceptor,
        provider: rustls::crypto::CryptoProvider,
    ) -> rustls::NamedGroup {
        handshake(acc, provider, rustls::DEFAULT_VERSIONS)
            .unwrap()
            .0
    }

    /// A provider that offers only `group`, like `openssl s_client -groups <group>`.
    fn only(group: rustls::NamedGroup) -> rustls::crypto::CryptoProvider {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups.retain(|g| g.name() == group);
        p
    }

    /// The order is the contract: dropping the `prefer-post-quantum` feature, or a rustls
    /// update that changes the default, fails here.
    #[test]
    fn the_default_policy_offers_x25519mlkem768_first_and_keeps_tls12() {
        use rustls::NamedGroup as G;
        let names = |p: rustls::crypto::CryptoProvider| -> Vec<G> {
            p.kx_groups.iter().map(|g| g.name()).collect()
        };
        assert_eq!(Policy::default(), Policy::Compatible);
        assert_eq!(
            names(Policy::Compatible.provider()),
            [G::X25519MLKEM768, G::X25519, G::secp256r1, G::secp384r1]
        );
        assert_eq!(
            names(Policy::Tls13.provider()),
            names(Policy::Compatible.provider())
        );
        assert_eq!(names(Policy::PqOnly.provider()), [G::X25519MLKEM768]);
        let v = |p: Policy| -> Vec<rustls::ProtocolVersion> {
            p.versions().iter().map(|v| v.version).collect()
        };
        use rustls::ProtocolVersion::{TLSv1_2, TLSv1_3};
        assert_eq!(v(Policy::Compatible), [TLSv1_3, TLSv1_2]);
        assert_eq!(v(Policy::Tls13), [TLSv1_3]);
        assert_eq!(v(Policy::PqOnly), [TLSv1_3]);
    }

    #[test]
    fn strict_modes_refuse_what_they_name_and_the_default_still_serves_tls12() {
        use rustls::{version::TLS12, version::TLS13, NamedGroup as G, ProtocolVersion as V};
        let d = scratch("policy");
        let (c, k) = make_cert(&d, "policy");
        let aws = rustls::crypto::aws_lc_rs::default_provider;

        let compat = acceptor_with(&c, &k, None, Policy::Compatible).unwrap();
        assert_eq!(
            handshake(&compat, aws(), &[&TLS12]).unwrap(),
            (G::X25519, V::TLSv1_2)
        );
        assert_eq!(
            handshake(&compat, only(G::secp256r1), &[&TLS13]).unwrap(),
            (G::secp256r1, V::TLSv1_3)
        );

        let tls13 = acceptor_with(&c, &k, None, Policy::Tls13).unwrap();
        assert!(handshake(&tls13, aws(), &[&TLS12]).is_err());
        assert_eq!(
            handshake(&tls13, only(G::X25519), &[&TLS13]).unwrap(),
            (G::X25519, V::TLSv1_3)
        );
        assert_eq!(
            handshake(&tls13, aws(), &[&TLS13, &TLS12]).unwrap(),
            (G::X25519MLKEM768, V::TLSv1_3)
        );

        let pq = acceptor_with(&c, &k, None, Policy::PqOnly).unwrap();
        assert!(handshake(&pq, only(G::X25519), &[&TLS13]).is_err());
        assert!(handshake(&pq, aws(), &[&TLS12]).is_err());
        assert_eq!(
            handshake(&pq, aws(), &[&TLS13, &TLS12]).unwrap(),
            (G::X25519MLKEM768, V::TLSv1_3)
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// A handshake the listener refuses goes through `accept` and is logged: it is counted.
    #[tokio::test]
    async fn a_refused_handshake_on_the_listener_is_logged() {
        use std::{sync::Arc, time::Duration};
        let d = scratch("refused");
        let (c, k) = make_cert(&d, "refused");
        let pq = acceptor_with(&c, &k, None, Policy::PqOnly).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        // a TLS 1.2-only client against the TLS 1.3-only pq-only listener
        let client = std::thread::spawn(move || {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
                .with_no_client_auth();
            let mut conn =
                rustls::ClientConnection::new(Arc::new(cfg), "localhost".try_into().unwrap())
                    .unwrap();
            let mut tcp = std::net::TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
            }
            Ok::<(), String>(())
        });
        let (s, _) = l.accept().await.unwrap();
        assert!(super::accept(&pq, s, Duration::from_secs(5))
            .await
            .is_none());
        assert!(
            super::REFUSED.count() > 0,
            "the listener logs the refused handshake"
        );
        assert!(client.join().unwrap().is_err());
        let _ = fs::remove_dir_all(&d);
    }

    /// The key type is the operator's: P-384 (PKCS#8 and SEC1), P-256 and RSA all load and
    /// serve the hybrid group on TLS 1.3 and a classical group on TLS 1.2.
    #[test]
    fn p384_p256_and_rsa_certificates_all_serve_the_hybrid_group() {
        use rustls::{version::TLS12, NamedGroup as G, ProtocolVersion as V};
        let d = scratch("keys");
        for kind in [Key::P384, Key::P384Sec1, Key::P256, Key::Rsa2048] {
            let (c, k) = make_cert_of(&d, &format!("{kind:?}"), kind);
            let acc = acceptor(&c, &k, None).unwrap_or_else(|e| panic!("{kind:?}: {e}"));
            assert_eq!(
                negotiated_group(&acc, rustls::crypto::aws_lc_rs::default_provider()),
                G::X25519MLKEM768,
                "{kind:?}"
            );
            assert_eq!(
                handshake(
                    &acc,
                    rustls::crypto::aws_lc_rs::default_provider(),
                    &[&TLS12]
                )
                .unwrap(),
                (G::X25519, V::TLSv1_2),
                "{kind:?}"
            );
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_listener_negotiates_x25519mlkem768_and_still_serves_a_classical_only_peer() {
        let d = scratch("pq");
        let (c, k) = make_cert(&d, "pq");
        let acc = acceptor(&c, &k, None).unwrap();
        let aws = rustls::crypto::aws_lc_rs::default_provider;
        assert_eq!(
            negotiated_group(&acc, aws()),
            rustls::NamedGroup::X25519MLKEM768
        );
        let mut classical = aws();
        classical
            .kx_groups
            .retain(|g| g.name() == rustls::NamedGroup::X25519);
        assert_eq!(
            negotiated_group(&acc, classical),
            rustls::NamedGroup::X25519
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_key_is_refused_before_readiness() {
        let err = optional_acceptor(
            Some(Path::new("/no/cert.pem")),
            None,
            None,
            Policy::default(),
        )
        .err()
        .expect("must fail");
        assert!(err.contains("requires a private key"), "{err}");
        assert!(optional_acceptor(None, None, None, Policy::default())
            .unwrap()
            .is_none());
    }

    #[test]
    fn missing_cert_file_names_the_path_only() {
        let d = scratch("miss");
        let k = d.join("k.pem");
        fs::write(
            &k,
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let missing = d.join("no-such-cert.pem");
        let err = acceptor(&missing, &k, None).err().expect("must fail");
        assert!(err.contains("no-such-cert.pem"), "{err}");
        assert!(!err.contains("BEGIN "), "{err}");
        let _ = fs::remove_dir_all(&d);
    }
}
