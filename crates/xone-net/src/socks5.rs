//! #2307 `--p2p.proxy`: outbound peer dials through a SOCKS5 proxy (RFC 1928, no
//! authentication), for example Tor, as Bitcoin Core `-proxy` and `-onlynet`. The proxy gets the
//! peer's IP address and port (`CONNECT` with an IPv4 or IPv6 address); no name is resolved.

use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

/// `--p2p.onlynet`: the networks this node dials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnlyNet {
    /// Any address (the default).
    #[default]
    Any,
    Ipv4,
    Ipv6,
    /// Only through `--p2p.proxy`: UDP discovery is off and every dial uses the proxy.
    Proxy,
}

impl std::str::FromStr for OnlyNet {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "" | "any" => Ok(Self::Any),
            "ipv4" => Ok(Self::Ipv4),
            "ipv6" => Ok(Self::Ipv6),
            "proxy" => Ok(Self::Proxy),
            _ => Err(format!("{s}: use ipv4, ipv6 or proxy")),
        }
    }
}

impl OnlyNet {
    /// Whether a dial to `addr` is allowed.
    pub fn allows(self, addr: &SocketAddr) -> bool {
        match self {
            Self::Any | Self::Proxy => true,
            Self::Ipv4 => addr.is_ipv4(),
            Self::Ipv6 => addr.is_ipv6(),
        }
    }
}

fn err(m: &str) -> io::Error {
    io::Error::other(format!("socks5: {m}"))
}

/// The `CONNECT` request for `dest`.
pub fn connect_request(dest: &SocketAddr) -> Vec<u8> {
    let mut r = vec![5, 1, 0];
    match dest {
        SocketAddr::V4(a) => {
            r.push(1);
            r.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            r.push(4);
            r.extend_from_slice(&a.ip().octets());
        }
    }
    r.extend_from_slice(&dest.port().to_be_bytes());
    r
}

/// A TCP stream to `dest` through the SOCKS5 proxy at `proxy`, within `limit`.
pub async fn connect(
    proxy: SocketAddr,
    dest: SocketAddr,
    limit: Duration,
) -> io::Result<TcpStream> {
    timeout(limit, async {
        let mut s = TcpStream::connect(proxy).await?;
        // greeting: version 5, one method, no authentication
        s.write_all(&[5, 1, 0]).await?;
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await?;
        if m != [5, 0] {
            return Err(err(
                "the proxy needs an authentication this node does not offer",
            ));
        }
        s.write_all(&connect_request(&dest)).await?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[0] != 5 {
            return Err(err("not a SOCKS5 answer"));
        }
        if head[1] != 0 {
            return Err(err(&format!("connect refused (reply {})", head[1])));
        }
        // the bound address: skip it
        let skip = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut n = [0u8; 1];
                s.read_exact(&mut n).await?;
                usize::from(n[0])
            }
            _ => return Err(err("bad address type in the answer")),
        };
        let mut rest = vec![0u8; skip + 2];
        s.read_exact(&mut rest).await?;
        Ok(s)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5: timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn onlynet_parses_and_filters() {
        let v4: SocketAddr = "192.0.2.1:30303".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:30303".parse().unwrap();
        assert_eq!("".parse::<OnlyNet>().unwrap(), OnlyNet::Any);
        assert!("ipv4".parse::<OnlyNet>().unwrap().allows(&v4));
        assert!(!"ipv4".parse::<OnlyNet>().unwrap().allows(&v6));
        assert!(!"ipv6".parse::<OnlyNet>().unwrap().allows(&v4));
        assert!(OnlyNet::Proxy.allows(&v6));
        assert!("tor".parse::<OnlyNet>().is_err());
    }

    #[test]
    fn the_connect_request_carries_the_address_and_port() {
        let v4: SocketAddr = "192.0.2.1:30303".parse().unwrap();
        assert_eq!(connect_request(&v4), [5, 1, 0, 1, 192, 0, 2, 1, 0x76, 0x5f]);
        let v6: SocketAddr = "[2001:db8::1]:8".parse().unwrap();
        let r = connect_request(&v6);
        assert_eq!((r[3], r.len(), r[20], r[21]), (4, 22, 0, 8));
    }

    /// A stub proxy: checks the greeting and the request, answers success, then relays bytes.
    #[tokio::test]
    async fn a_dial_goes_through_a_local_proxy() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = l.local_addr().unwrap();
        let dest: SocketAddr = "192.0.2.7:30303".parse().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req.to_vec(), connect_request(&dest));
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            s.write_all(b"hello").await.unwrap();
        });
        let mut s = connect(proxy, dest, Duration::from_secs(5)).await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn a_refusal_or_an_auth_demand_is_an_error() {
        for answer in [&[5u8, 0xff][..], &[5, 0, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0][..]] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = l.local_addr().unwrap();
            let a = answer.to_vec();
            let srv = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                let (first, rest) = a.split_at(2);
                s.write_all(first).await.unwrap();
                if !rest.is_empty() {
                    let mut req = [0u8; 10];
                    s.read_exact(&mut req).await.unwrap();
                    s.write_all(rest).await.unwrap();
                }
            });
            let dest: SocketAddr = "192.0.2.7:30303".parse().unwrap();
            assert!(connect(proxy, dest, Duration::from_secs(5)).await.is_err());
            srv.await.unwrap();
        }
    }
}
