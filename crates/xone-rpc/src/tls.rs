//! Native TLS for HTTP and WebSocket RPC (#542). Certificates are loaded from PEM files
//! at start; an invalid cert or key refuses the listener and never logs secret material.

use std::{fs, path::Path, sync::Arc};

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
// PEM decoding uses rustls-pki-types' PemObject trait.
pub use tokio_rustls::TlsAcceptor;
pub use tokio_rustls::TlsAcceptor as Acceptor;

/// Builds a TLS acceptor from PEM files. `client_ca` when set requires a client certificate
/// issued by that CA (mTLS). Failures name the path and never include file contents.
pub fn acceptor(cert: &Path, key: &Path, client_ca: Option<&Path>) -> Result<TlsAcceptor, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?;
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
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Requires both the cert and the key, or neither. When both are set the files are loaded
/// so an invalid key prevents readiness.
pub fn optional_acceptor(
    cert: Option<&Path>,
    key: Option<&Path>,
    client_ca: Option<&Path>,
) -> Result<Option<TlsAcceptor>, String> {
    match (cert, key, client_ca) {
        (None, None, None) => Ok(None),
        (None, None, Some(ca)) => Err(format!(
            "tls client CA {} requires --http.tls.cert and --http.tls.key (or the ws flags)",
            ca.display()
        )),
        (Some(_), None, _) => Err("tls: a certificate file requires a private key file".into()),
        (None, Some(_), _) => Err("tls: a private key file requires a certificate file".into()),
        (Some(c), Some(k), ca) => acceptor(c, k, ca).map(Some),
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
/// is common on hosts that issue certificates). XOR-INT-42.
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
    use super::{acceptor, optional_acceptor};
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

    fn make_cert(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let cert = dir.join(format!("{name}.crt"));
        let key = dir.join(format!("{name}.key"));
        let out = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args(["-days", "1", "-nodes", "-subj", "/CN=localhost"])
            .output()
            .expect("openssl");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        (cert, key)
    }

    /// XOR-INT-42: a key wider than 0600 is flagged but still loads; a directory or an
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

    #[test]
    fn missing_key_is_refused_before_readiness() {
        let err = optional_acceptor(Some(Path::new("/no/cert.pem")), None, None)
            .err()
            .expect("must fail");
        assert!(err.contains("requires a private key"), "{err}");
        assert!(optional_acceptor(None, None, None).unwrap().is_none());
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
