//! Async upstream proxy clients (SOCKS5 RFC 1928/1929 and HTTP CONNECT),
//! strict proxy URL parsing with credential redaction, health checks, and mock servers.

pub mod bind;
pub mod health;
pub mod http_connect;
pub mod mock_server;
pub mod socks5;
pub mod stream;
pub mod url_parse;

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use pb_core::ProxyKind;
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub use bind::{connect_socket_addr_with_bind, connect_tcp_with_bind, OutboundBind};
pub use health::{test_proxy, test_proxy_chain};
pub use stream::ProxyStream;
pub use url_parse::{parse_proxy_url, redact_url, ParsedProxyUrl};

/// Target destination requested through an upstream proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl ProxyTarget {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    /// Formats `host:port` suitable for HTTP `CONNECT` / `Host` headers (brackets IPv6 literals).
    pub fn to_authority(&self) -> String {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }
}

/// Optional username/password credentials. Password is never printed in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Concrete resolved endpoint used to dial an upstream proxy.
#[derive(Debug, Clone)]
pub struct ProxyEndpoint {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub credentials: Option<ProxyCredentials>,
    pub outbound_bind: Option<OutboundBind>,
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("invalid proxy URL: {0}")]
    InvalidUrl(String),
    #[error("proxy connection timed out after {0:?}")]
    Timeout(Duration),
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SOCKS5 protocol error: {0}")]
    Socks5Protocol(String),
    #[error("SOCKS5 authentication failed")]
    Socks5AuthFailed,
    #[error("SOCKS5 server rejected connection (code {code:#04x}): {message}")]
    Socks5Reply { code: u8, message: &'static str },
    #[error("HTTP CONNECT failed with status {status}: {reason}")]
    HttpConnectRejected { status: u16, reason: String },
    #[error("HTTP CONNECT protocol error: {0}")]
    HttpProtocol(String),
    #[error("invalid target domain `{0}` (exceeds 255 bytes or contains illegal characters)")]
    InvalidTarget(String),
    #[error("proxy chain cannot be empty")]
    EmptyChain,
    #[error("proxy chain failed at hop {hop}/{total} ({endpoint}): {source}")]
    ChainHopFailed {
        hop: usize,
        total: usize,
        endpoint: String,
        #[source]
        source: Box<ProxyError>,
    },
}

/// Converts a proxy endpoint host/port into a [`ProxyTarget`] suitable for tunneling through an upstream hop.
fn endpoint_as_target(endpoint: &ProxyEndpoint) -> ProxyTarget {
    let host = endpoint.host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ProxyTarget::Ip(SocketAddr::new(ip, endpoint.port))
    } else {
        ProxyTarget::Domain(host.to_string(), endpoint.port)
    }
}

/// Connects through an ordered chain of proxies (`chain` is in **dial order**:
/// `[first_dialed_from_pc, ..., entry_proxy]`) to reach `target`.
///
/// Only `chain[0].outbound_bind` is applied to the local TCP socket opened by this PC;
/// subsequent hops are negotiated strictly inside the established tunnel stream.
pub async fn connect_via_proxy_chain(
    chain: &[ProxyEndpoint],
    target: &ProxyTarget,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<ProxyStream, ProxyError> {
    let Some(first) = chain.first() else {
        return Err(ProxyError::EmptyChain);
    };
    if chain.len() == 1 {
        return connect_via_proxy(first, target, connect_timeout, handshake_timeout).await;
    }

    let total = chain.len();
    let tcp = connect_tcp_with_bind(
        &first.host,
        first.port,
        first.outbound_bind.as_ref(),
        connect_timeout,
    )
    .await
    .map_err(|source| ProxyError::ChainHopFailed {
        hop: 1,
        total,
        endpoint: format!("{}:{}", first.host, first.port),
        source: Box::new(source),
    })?;

    let mut stream = ProxyStream::new(tcp, Vec::new());

    for (idx, hop) in chain.iter().enumerate() {
        let hop_target = match chain.get(idx + 1) {
            Some(next) => endpoint_as_target(next),
            None => target.clone(),
        };
        let label = format!("{}:{}", hop.host, hop.port);
        match hop.kind {
            ProxyKind::Socks5 => {
                stream = timeout(
                    handshake_timeout,
                    socks5::handshake(stream, &hop_target, hop.credentials.as_ref()),
                )
                .await
                .map_err(|_| ProxyError::Timeout(handshake_timeout))
                .and_then(|res| res)
                .map_err(|source| ProxyError::ChainHopFailed {
                    hop: idx + 1,
                    total,
                    endpoint: label,
                    source: Box::new(source),
                })?;
            }
            ProxyKind::Http => {
                let leftover = timeout(
                    handshake_timeout,
                    http_connect::handshake_raw(&mut stream, &hop_target, hop.credentials.as_ref()),
                )
                .await
                .map_err(|_| ProxyError::Timeout(handshake_timeout))
                .and_then(|res| res)
                .map_err(|source| ProxyError::ChainHopFailed {
                    hop: idx + 1,
                    total,
                    endpoint: label,
                    source: Box::new(source),
                })?;
                stream.prepend_prefix(leftover);
            }
        }
    }

    Ok(stream)
}

/// Connects to `endpoint` and performs the SOCKS5 or HTTP CONNECT handshake toward `target`.
pub async fn connect_via_proxy(
    endpoint: &ProxyEndpoint,
    target: &ProxyTarget,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<ProxyStream, ProxyError> {
    let stream = connect_tcp_with_bind(
        &endpoint.host,
        endpoint.port,
        endpoint.outbound_bind.as_ref(),
        connect_timeout,
    )
    .await?;

    match endpoint.kind {
        ProxyKind::Socks5 => {
            let s = timeout(
                handshake_timeout,
                socks5::handshake(stream, target, endpoint.credentials.as_ref()),
            )
            .await
            .map_err(|_| ProxyError::Timeout(handshake_timeout))??;
            Ok(ProxyStream::new(s, Vec::new()))
        }
        ProxyKind::Http => timeout(
            handshake_timeout,
            http_connect::handshake(stream, target, endpoint.credentials.as_ref()),
        )
        .await
        .map_err(|_| ProxyError::Timeout(handshake_timeout))?,
    }
}

fn configure_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn connect_via_proxy_chain_2hop_socks5_then_http_connect() {
        // Echo server as final target.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let hop2_http =
            mock_server::start_mock_http_connect("127.0.0.1:0", None, Some(echo_addr), Vec::new())
                .await
                .unwrap();
        let hop1_socks = mock_server::start_mock_socks5("127.0.0.1:0", None, Some(hop2_http.addr))
            .await
            .unwrap();

        let chain = vec![
            ProxyEndpoint {
                kind: ProxyKind::Socks5,
                host: hop1_socks.addr.ip().to_string(),
                port: hop1_socks.addr.port(),
                credentials: None,
                outbound_bind: None,
            },
            ProxyEndpoint {
                kind: ProxyKind::Http,
                host: hop2_http.addr.ip().to_string(),
                port: hop2_http.addr.port(),
                credentials: None,
                outbound_bind: None,
            },
        ];

        let target = ProxyTarget::Domain("example.test".into(), 443);
        let mut stream = connect_via_proxy_chain(
            &chain,
            &target,
            Duration::from_secs(3),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        stream.write_all(b"CHAIN-OK").await.unwrap();
        let mut resp = [0u8; 8];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"CHAIN-OK");

        // Verify hop 1 saw CONNECT to hop 2, and hop 2 saw CONNECT to final domain.
        let r1 = hop1_socks.recorded();
        let r2 = hop2_http.recorded();
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].port, hop2_http.addr.port());
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].target, "example.test");
        assert_eq!(r2[0].port, 443);
    }

    #[tokio::test]
    async fn connect_via_proxy_chain_reports_failing_hop() {
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let chain = vec![
            ProxyEndpoint {
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: dead_port,
                credentials: None,
                outbound_bind: None,
            },
            ProxyEndpoint {
                kind: ProxyKind::Http,
                host: "127.0.0.1".into(),
                port: 8080,
                credentials: None,
                outbound_bind: None,
            },
        ];
        let err = connect_via_proxy_chain(
            &chain,
            &ProxyTarget::Domain("example.com".into(), 80),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(
            err,
            ProxyError::ChainHopFailed {
                hop: 1,
                total: 2,
                ..
            }
        ));
    }
}
