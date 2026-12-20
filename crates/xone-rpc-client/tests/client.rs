#![expect(clippy::unwrap_used)] // integration test: a panic is the failure report
//! the client against a fixture HTTP server answering like an xOneRS node.

use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

use serde_json::{json, Value};
use xone_rpc_client::{Client, Error};

/// Serves one connection per entry: `f(request) -> (status, body, delay)`.
fn serve(n: usize, f: fn(&Value) -> (u16, String, u64)) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    thread::spawn(move || {
        for s in l.incoming().take(n) {
            let mut s = s.unwrap();
            let mut buf = vec![0u8; 65536];
            let mut got = Vec::new();
            loop {
                let k = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..k]);
                let t = String::from_utf8_lossy(&got).to_string();
                if let Some((h, b)) = t.split_once("\r\n\r\n") {
                    let len: usize = h
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if b.len() >= len {
                        let req: Value = serde_json::from_str(b).unwrap();
                        let (st, body, delay) = f(&req);
                        let body = body.replace("$ID", &req["id"].to_string());
                        thread::sleep(Duration::from_millis(delay));
                        let _ = write!(
                            s,
                            "HTTP/1.1 {st} X\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        break;
                    }
                }
            }
        }
    });
    url
}

#[test]
fn errors_stay_typed() {
    let url = serve(3, |r| {
        match r["method"].as_str().unwrap() {
        "eth_call" => (
            200,
            r#"{"jsonrpc":"2.0","id":$ID,"error":{"code":3,"message":"execution reverted","data":"0x08c379a0"}}"#.into(),
            0,
        ),
        "eth_chainId" => (503, "busy".into(), 0),
        _ => (200, r#"{"jsonrpc":"2.0","id":$ID,"result":7}"#.into(), 0),
    }
    });
    let c = Client::new(&url).unwrap();
    match c.raw(
        "eth_call",
        json!([{"to": "0x00000000000000000000000000000000000000aa"}, "latest"]),
    ) {
        Err(Error::Rpc {
            code: 3,
            data: Some(d),
            ..
        }) => assert_eq!(d, json!("0x08c379a0")),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        c.raw("eth_chainId", json!([])),
        Err(Error::Http { status: 503 })
    ));
    assert_eq!(c.raw("eth_blockNumber", json!([])).unwrap(), json!(7));
    assert!(matches!(Client::new("ftp://x"), Err(Error::Transport(_))));
}

#[test]
fn a_trickling_server_still_times_out() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n");
        // one byte every 20 ms: never idle for a 50 ms poll; stops when the client hangs up
        while s.write_all(b" ").is_ok() {
            thread::sleep(Duration::from_millis(20));
        }
    });
    let c = Client::new(&url)
        .unwrap()
        .with_timeout(Duration::from_millis(500));
    let t = std::time::Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(c.raw("eth_blockNumber", json!([]))).unwrap());
    let got = rx.recv_timeout(Duration::from_secs(5));
    assert!(matches!(got, Ok(Err(Error::Timeout))), "{got:?}");
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_trickling_tls_handshake_still_times_out() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}/", l.local_addr().unwrap());
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf); // the ClientHello
                                  // a 16 KiB handshake record header, then its body one byte every 20 ms
        let _ = s.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
        while s.write_all(&[0]).is_ok() {
            thread::sleep(Duration::from_millis(20));
        }
    });
    let c = Client::new(&url)
        .unwrap()
        .with_timeout(Duration::from_millis(500));
    let t = std::time::Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(c.raw("eth_blockNumber", json!([]))).unwrap());
    let got = rx.recv_timeout(Duration::from_secs(5));
    assert!(matches!(got, Ok(Err(Error::Timeout))), "{got:?}");
    assert!(t.elapsed() < Duration::from_secs(2));
}

// ---- https (the `openssl` command mints a CA and a server certificate for 127.0.0.1) ----

mod tls {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        path::Path,
        process::Command,
        sync::Arc,
        thread,
    };

    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use serde_json::json;
    use xone_rpc_client::{Client, Error};

    fn openssl(args: &[&str]) {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(out.status.success(), "openssl {args:?} failed");
    }

    /// Writes ca.pem, server.pem and server.key into `dir`.
    fn mint(dir: &Path) {
        let s = |n: &str| dir.join(n).to_str().unwrap().to_string();
        std::fs::write(
            dir.join("san.cnf"),
            "[v3]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        )
        .unwrap();
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("ca.key"),
            "-out",
            &s("ca.pem"),
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-nodes",
            "-subj",
            "/CN=xone-test-ca",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("server.key"),
            "-out",
            &s("server.csr"),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            &s("server.csr"),
            "-CA",
            &s("ca.pem"),
            "-CAkey",
            &s("ca.key"),
            "-CAcreateserial",
            "-out",
            &s("server.pem"),
            "-days",
            "2",
            "-extfile",
            &s("san.cnf"),
            "-extensions",
            "v3",
        ]);
    }

    /// One TLS server answering `n` JSON-RPC calls with `eth_chainId = 0x33`; the body is sent in
    /// two writes and the socket is closed without `close_notify` when `abrupt` is set.
    fn serve(dir: &Path, n: usize, abrupt: bool) -> String {
        serve_with(
            dir,
            n,
            abrupt,
            rustls::crypto::aws_lc_rs::default_provider(),
        )
    }

    /// As [`serve`], with the server's own provider (its key exchange groups).
    fn serve_with(
        dir: &Path,
        n: usize,
        abrupt: bool,
        provider: rustls::crypto::CryptoProvider,
    ) -> String {
        let certs = CertificateDer::pem_file_iter(dir.join("server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("server.key")).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let cfg = Arc::new(cfg);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/", l.local_addr().unwrap());
        thread::spawn(move || {
            for tcp in l.incoming().take(n) {
                let tcp = tcp.unwrap();
                let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let mut s = rustls::StreamOwned::new(conn, tcp);
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let k = s.read(&mut buf).unwrap_or(0);
                    if k == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..k]);
                    let t = String::from_utf8_lossy(&got).to_string();
                    if let Some((h, b)) = t.split_once("\r\n\r\n") {
                        let len: usize = h
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .unwrap()
                            .parse()
                            .unwrap();
                        if b.len() >= len {
                            let req: serde_json::Value = serde_json::from_str(b).unwrap();
                            let body = format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":\"0x33\"}}",
                                req["id"]
                            );
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(head.as_bytes());
                            let _ = s.flush();
                            let _ = s.write_all(body.as_bytes());
                            let _ = s.flush();
                            break;
                        }
                    }
                }
                if abrupt {
                    // drop the TCP socket with no close_notify alert
                    let _ = s.sock.shutdown(std::net::Shutdown::Both);
                }
            }
        });
        url
    }

    #[test]
    fn a_trickling_tls_record_still_times_out() {
        let dir = tempfile::tempdir().unwrap();
        mint(dir.path());
        let certs = CertificateDer::pem_file_iter(dir.path().join("server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.path().join("server.key")).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/", l.local_addr().unwrap());
        thread::spawn(move || {
            let (mut tcp, _) = l.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
            // handshake, then read until the request has arrived
            let mut buf = [0u8; 4096];
            while conn.is_handshaking() || conn.reader().read(&mut buf).is_err() {
                conn.complete_io(&mut tcp).unwrap();
            }
            // one 16 KiB record holding the answer, sent one byte every 20 ms
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 16000\r\n\r\n";
            conn.writer().write_all(head.as_bytes()).unwrap();
            conn.writer().write_all(&[b' '; 16000]).unwrap();
            let mut wire = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut wire).unwrap();
            }
            for b in wire {
                if tcp.write_all(&[b]).is_err() {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        let ca = std::fs::read(dir.path().join("ca.pem")).unwrap();
        let c = Client::new(&url)
            .unwrap()
            .with_ca_pem(&ca)
            .unwrap()
            .with_timeout(std::time::Duration::from_millis(1500));
        let t = std::time::Instant::now();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || tx.send(c.raw("eth_blockNumber", json!([]))).unwrap());
        let got = rx.recv_timeout(std::time::Duration::from_secs(8));
        assert!(matches!(got, Ok(Err(Error::Timeout))), "{got:?}");
        assert!(t.elapsed() < std::time::Duration::from_secs(4));
    }

    #[test]
    fn https_with_a_private_ca_answers() {
        let dir = tempfile::tempdir().unwrap();
        mint(dir.path());
        let url = serve(dir.path(), 2, false);
        let ca = std::fs::read(dir.path().join("ca.pem")).unwrap();
        let c = Client::new(&url).unwrap().with_ca_pem(&ca).unwrap();
        assert_eq!(c.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
        assert_eq!(c.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
    }

    /// `with_tls_policy`: the default client falls back to X25519 against a signer without the
    /// hybrid group; `PqOnly` fails the call instead, and still reaches a hybrid-capable server.
    #[test]
    fn the_tls_policy_decides_whether_a_classical_only_server_is_reached() {
        use xone_rpc_client::Policy;
        let dir = tempfile::tempdir().unwrap();
        mint(dir.path());
        let ca = std::fs::read(dir.path().join("ca.pem")).unwrap();
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical
            .kx_groups
            .retain(|g| g.name() == rustls::NamedGroup::X25519);
        let url = serve_with(dir.path(), 2, false, classical);
        let compat = Client::new(&url).unwrap().with_ca_pem(&ca).unwrap();
        assert_eq!(compat.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
        let strict = Client::new(&url)
            .unwrap()
            .with_ca_pem(&ca)
            .unwrap()
            .with_tls_policy(Policy::PqOnly)
            .unwrap();
        match strict.raw("eth_chainId", json!([])).unwrap_err() {
            Error::Transport(m) => assert!(m.contains("TLS handshake"), "{m}"),
            e => panic!("unexpected {e:?}"),
        }
        // the private CA survives a policy change made after it, and a hybrid server is reached
        let url = serve(dir.path(), 1, false);
        let strict = Client::new(&url)
            .unwrap()
            .with_tls_policy(Policy::PqOnly)
            .unwrap()
            .with_ca_pem(&ca)
            .unwrap();
        assert_eq!(strict.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
        assert!(Client::new("http://127.0.0.1:1/")
            .unwrap()
            .with_tls_policy(Policy::PqOnly)
            .is_err());
    }

    #[test]
    fn https_without_the_ca_is_refused_by_the_certificate_check() {
        let dir = tempfile::tempdir().unwrap();
        mint(dir.path());
        let url = serve(dir.path(), 1, false);
        let err = Client::new(&url)
            .unwrap()
            .raw("eth_chainId", json!([]))
            .unwrap_err();
        match err {
            Error::Transport(m) => assert!(m.contains("TLS handshake"), "{m}"),
            e => panic!("unexpected {e:?}"),
        }
    }

    #[test]
    fn a_close_without_close_notify_still_gives_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        mint(dir.path());
        let url = serve(dir.path(), 1, true);
        let ca = std::fs::read(dir.path().join("ca.pem")).unwrap();
        let c = Client::new(&url).unwrap().with_ca_pem(&ca).unwrap();
        assert_eq!(c.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
    }

    #[test]
    fn a_ca_file_needs_https_and_a_certificate() {
        assert!(Client::new("http://127.0.0.1:1/")
            .unwrap()
            .with_ca_pem(b"x")
            .is_err());
        assert!(Client::new("https://127.0.0.1:1/")
            .unwrap()
            .with_ca_pem(b"not a pem")
            .is_err());
    }

    #[test]
    fn other_schemes_are_refused() {
        assert!(Client::new("ftp://x/").is_err());
        assert!(Client::new("https://").is_err());
    }
}
