//! Async upstream proxy clients (SOCKS5 RFC 1928/1929 and HTTP CONNECT),
//! strict proxy URL parsing with credential redaction, health checks, and mock servers.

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

pub use health::test_proxy;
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
}

/// Connects to `endpoint` and performs the SOCKS5 or HTTP CONNECT handshake toward `target`.
pub async fn connect_via_proxy(
    endpoint: &ProxyEndpoint,
    target: &ProxyTarget,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<ProxyStream, ProxyError> {
    let addr = format_host_port(&endpoint.host, endpoint.port);
    let stream = timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| ProxyError::Timeout(connect_timeout))??;

    configure_tcp(&stream);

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

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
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
