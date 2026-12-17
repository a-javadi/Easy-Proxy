//! In-process async mock SOCKS5 and HTTP CONNECT proxy servers.
//!
//! Used by unit tests, integration tests (`pb-relay`), and `pb-cli` for Windows manual tests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::ProxyCredentials;

/// Record of each CONNECT request observed by a mock proxy server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedConnect {
    pub target: String,
    pub port: u16,
}

/// Running mock proxy server handle (aborts on drop).
pub struct MockProxyHandle {
    pub addr: SocketAddr,
    pub log: Arc<Mutex<Vec<RecordedConnect>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockProxyHandle {
    pub fn recorded(&self) -> Vec<RecordedConnect> {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Drop for MockProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Starts an in-process SOCKS5 server.
/// If `override_upstream` is `Some(addr)`, all CONNECT requests forward to `addr` instead of the
/// requested target (handy for offline unit tests with domain targets like `example.com:443`).
pub async fn start_mock_socks5(
    bind_addr: &str,
    required_auth: Option<ProxyCredentials>,
    override_upstream: Option<SocketAddr>,
) -> std::io::Result<MockProxyHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_bg = Arc::clone(&log);
    let (tx, mut rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break };
                    let auth = required_auth.clone();
                    let log_c = Arc::clone(&log_bg);
                    tokio::spawn(async move {
                        if let Err(err) = handle_socks5(stream, auth.as_ref(), override_upstream, log_c).await {
                            warn!(peer = %peer, error = %err, "mock SOCKS5 session error");
                        }
                    });
                }
            }
        }
    });

    Ok(MockProxyHandle {
        addr,
        log,
        shutdown_tx: Some(tx),
    })
}

/// Starts an in-process HTTP CONNECT proxy server.
/// If `extra_reply_bytes` is non-empty, those bytes are appended to the exact same write as
/// `HTTP/1.1 200 Connection Established\r\n\r\n` to verify zero-swallow buffering.
pub async fn start_mock_http_connect(
    bind_addr: &str,
    required_auth: Option<ProxyCredentials>,
    override_upstream: Option<SocketAddr>,
    extra_reply_bytes: Vec<u8>,
) -> std::io::Result<MockProxyHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_bg = Arc::clone(&log);
    let (tx, mut rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break };
                    let auth = required_auth.clone();
                    let log_c = Arc::clone(&log_bg);
                    let extra = extra_reply_bytes.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_http_connect(stream, auth.as_ref(), override_upstream, &extra, log_c).await {
                            warn!(peer = %peer, error = %err, "mock HTTP CONNECT session error");
                        }
                    });
                }
            }
        }
    });

    Ok(MockProxyHandle {
        addr,
        log,
        shutdown_tx: Some(tx),
    })
}

async fn handle_socks5(
    mut client: TcpStream,
    required_auth: Option<&ProxyCredentials>,
    override_upstream: Option<SocketAddr>,
    log: Arc<Mutex<Vec<RecordedConnect>>>,
) -> std::io::Result<()> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    client.read_exact(&mut methods).await?;

    if let Some(req_creds) = required_auth {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;

        let mut v_ulen = [0u8; 2];
        client.read_exact(&mut v_ulen).await?;
        let mut u = vec![0u8; usize::from(v_ulen[1])];
        client.read_exact(&mut u).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut p = vec![0u8; usize::from(plen[0])];
        client.read_exact(&mut p).await?;

        if u == req_creds.username.as_bytes() && p == req_creds.password.as_bytes() {
            client.write_all(&[0x01, 0x00]).await?;
        } else {
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
    } else {
        client.write_all(&[0x05, 0x00]).await?;
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    let target_host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut d = vec![0u8; usize::from(len[0])];
            client.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };
    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    info!(target = %target_host, port, "MOCK SOCKS5 CONNECT");
    log.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(RecordedConnect {
            target: target_host.clone(),
            port,
        });

    let dial_res = match override_upstream {
        Some(addr) => TcpStream::connect(addr).await,
        None => {
            let dst = if target_host.contains(':') {
                format!("[{target_host}]:{port}")
            } else {
                format!("{target_host}:{port}")
            };
            TcpStream::connect(dst).await
        }
    };

    let mut upstream = match dial_res {
        Ok(s) => s,
        Err(_) => {
            client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_http_connect(
    mut client: TcpStream,
    required_auth: Option<&ProxyCredentials>,
    override_upstream: Option<SocketAddr>,
    extra_reply_bytes: &[u8],
    log: Arc<Mutex<Vec<RecordedConnect>>>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 || buf.len() > 8192 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    if method != "CONNECT" {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await?;
        return Ok(());
    }

    if let Some(req_creds) = required_auth {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", req_creds.username, req_creds.password))
        );
        let authorized = lines.any(|line| {
            let mut kv = line.splitn(2, ':');
            let k = kv.next().unwrap_or("").trim();
            let v = kv.next().unwrap_or("").trim();
            k.eq_ignore_ascii_case("proxy-authorization") && v == expected
        });
        if !authorized {
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await?;
            return Ok(());
        }
    }

    let (host, port) = split_authority(authority);
    info!(target = %host, port, "MOCK HTTP CONNECT");
    log.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(RecordedConnect {
            target: host.clone(),
            port,
        });

    let dial_res = match override_upstream {
        Some(addr) => TcpStream::connect(addr).await,
        None => TcpStream::connect(authority).await,
    };

    let mut upstream = match dial_res {
        Ok(s) => s,
        Err(_) => {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await?;
            return Ok(());
        }
    };

    let mut resp = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
    resp.extend_from_slice(extra_reply_bytes);
    client.write_all(&resp).await?;

    // Forward any bytes client sent pipelined after headers
    let leftover = &buf[header_end + 4..];
    if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }

    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn split_authority(auth: &str) -> (String, u16) {
    if let Some(rest) = auth.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once("]:") {
            return (host.to_string(), port_part.parse().unwrap_or(0));
        }
    }
    if let Some((host, port_part)) = auth.rsplit_once(':') {
        return (host.to_string(), port_part.parse().unwrap_or(0));
    }
    (auth.to_string(), 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use pb_core::{ProxyHealthState, ProxyKind};

    use crate::{connect_via_proxy, test_proxy, ProxyEndpoint, ProxyError, ProxyTarget};

    async fn start_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn start_http_204_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn socks5_domain_ipv4_ipv6_and_auth() {
        let echo = start_echo_server().await;
        let creds = ProxyCredentials {
            username: "bob".into(),
            password: "s3cr3t!".into(),
        };
        let proxy = start_mock_socks5("127.0.0.1:0", Some(creds.clone()), Some(echo))
            .await
            .unwrap();

        let ep = ProxyEndpoint {
            kind: ProxyKind::Socks5,
            host: proxy.addr.ip().to_string(),
            port: proxy.addr.port(),
            credentials: Some(creds),
            outbound_bind: None,
        };

        // 1. Domain target
        let mut s = connect_via_proxy(
            &ep,
            &ProxyTarget::Domain("example.com".into(), 443),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        s.write_all(b"hello-socks5").await.unwrap();
        let mut out = [0u8; 12];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello-socks5");

        // 2. IPv4 target
        let mut s4 = connect_via_proxy(
            &ep,
            &ProxyTarget::Ip("93.184.216.34:443".parse().unwrap()),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        s4.write_all(b"v4").await.unwrap();
        let mut b2 = [0u8; 2];
        s4.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"v4");

        // 3. IPv6 target
        let mut s6 = connect_via_proxy(
            &ep,
            &ProxyTarget::Ip("[2001:db8::1]:443".parse().unwrap()),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        s6.write_all(b"v6").await.unwrap();
        s6.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"v6");

        assert_eq!(proxy.recorded().len(), 3);
        assert_eq!(proxy.recorded()[0].target, "example.com");

        // 4. Wrong password fails
        let bad_ep = ProxyEndpoint {
            credentials: Some(ProxyCredentials {
                username: "bob".into(),
                password: "wrong".into(),
            }),
            ..ep
        };
        let err = connect_via_proxy(
            &bad_ep,
            &ProxyTarget::Domain("example.com".into(), 443),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, ProxyError::Socks5AuthFailed));
    }

    #[tokio::test]
    async fn http_connect_preserves_trailing_bytes_and_checks_auth() {
        let echo = start_echo_server().await;
        let creds = ProxyCredentials {
            username: "alice".into(),
            password: "pw".into(),
        };
        // Server appends "BANNER\r\n" right after the 200 headers in the same segment!
        let proxy = start_mock_http_connect(
            "127.0.0.1:0",
            Some(creds.clone()),
            Some(echo),
            b"BANNER\r\n".to_vec(),
        )
        .await
        .unwrap();

        let ep = ProxyEndpoint {
            kind: ProxyKind::Http,
            host: proxy.addr.ip().to_string(),
            port: proxy.addr.port(),
            credentials: Some(creds),
            outbound_bind: None,
        };

        let mut s = connect_via_proxy(
            &ep,
            &ProxyTarget::Domain("ssh.example.com".into(), 22),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        // Must receive the exact trailing bytes without swallowing them!
        let mut banner = [0u8; 8];
        s.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"BANNER\r\n");

        // And subsequent echo traffic still works!
        s.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        s.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"ping");

        // Auth failure -> 407
        let bad_ep = ProxyEndpoint {
            credentials: None,
            ..ep
        };
        let err = connect_via_proxy(
            &bad_ep,
            &ProxyTarget::Domain("example.com".into(), 443),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(
            err,
            ProxyError::HttpConnectRejected { status: 407, .. }
        ));
    }

    #[tokio::test]
    async fn health_check_reports_ok_and_down() {
        let http_srv = start_http_204_server().await;
        let proxy = start_mock_socks5("127.0.0.1:0", None, Some(http_srv))
            .await
            .unwrap();
        let ep = ProxyEndpoint {
            kind: ProxyKind::Socks5,
            host: proxy.addr.ip().to_string(),
            port: proxy.addr.port(),
            credentials: None,
            outbound_bind: None,
        };

        let ok = test_proxy(
            &ep,
            "http://example.com/generate_204",
            Duration::from_secs(3),
        )
        .await;
        assert!(ok.ok);
        assert_eq!(ok.state, ProxyHealthState::Ok);
        assert!(ok.latency_ms.is_some());

        // Drop proxy -> Down
        drop(proxy);
        let down = test_proxy(
            &ep,
            "http://example.com/generate_204",
            Duration::from_secs(2),
        )
        .await;
        assert!(!down.ok);
        assert_eq!(down.state, ProxyHealthState::Down);
    }
}
