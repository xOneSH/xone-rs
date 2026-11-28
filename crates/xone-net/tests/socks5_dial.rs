#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #2307 `--p2p.proxy` and `--p2p.onlynet` through `Peers::dial`.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use alloy_primitives::B256;
use secp256k1::SecretKey;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xone_net::{
    peers::{Config, Peers},
    rlpx::peer_id,
    socks5::OnlyNet,
    NetError,
};

fn key(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).unwrap()
}

fn cfg() -> Config {
    Config::new("xone-test", 5551, B256::repeat_byte(0x42))
}

/// A one-connection SOCKS5 proxy on loopback: it takes an IPv4 CONNECT, dials the address and
/// relays both ways. `used` counts the connections it relayed.
async fn proxy(used: Arc<AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut g = [0u8; 3];
        s.read_exact(&mut g).await.unwrap();
        s.write_all(&[5, 0]).await.unwrap();
        let mut req = [0u8; 10];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(&req[..4], &[5, 1, 0, 1]);
        let ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
        let port = u16::from_be_bytes([req[8], req[9]]);
        let mut up = TcpStream::connect((ip, port)).await.unwrap();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        used.fetch_add(1, Ordering::SeqCst);
        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
    });
    at
}

#[tokio::test]
async fn a_dial_goes_through_the_proxy_and_onlynet_refuses_other_families() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (b, _rb) = Peers::new(cfg(), key(2));
    let acceptor = b.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });
    let used = Arc::new(AtomicUsize::new(0));
    let mut c = cfg();
    c.proxy = Some(proxy(used.clone()).await);
    c.onlynet = OnlyNet::Proxy;
    let (a, _ra) = Peers::new(c, key(1));
    assert_eq!(
        timeout(Duration::from_secs(10), a.dial(addr, b.id()))
            .await
            .expect("dial timed out")
            .unwrap(),
        b.id()
    );
    assert_eq!(used.load(Ordering::SeqCst), 1, "the dial used the proxy");

    let mut c = cfg();
    c.onlynet = OnlyNet::Ipv6;
    let (v6, _r) = Peers::new(c, key(3));
    let e = v6.dial(addr, peer_id(&key(4))).await.unwrap_err();
    assert!(matches!(e, NetError::NetRestricted(_)), "{e}");
}
