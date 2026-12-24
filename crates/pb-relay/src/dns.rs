//! Lightweight, bounded DNS forwarder supporting `UDP`, `TCP`, `DoT` (TLS:853), and `DoH` (HTTPS:443),
//! routed via `Direct`, an outbound network adapter (`OutboundBind`), or a full proxy chain.
//!
//! Uses `tokio-native-tls` (Windows Schannel on Windows) so zero OpenSSL or VC runtime DLLs are needed.
//! When a `UDP` DNS server is routed via a `Proxy`/chain, queries are automatically upgraded to
//! RFC 1035 `TCP/53` inside the proxy tunnel so zero raw UDP packets leak outside the proxy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use pb_core::{Config, DnsHealth, DnsKind, DnsServer, Target};
use pb_proxy::{
    connect_socket_addr_with_bind, connect_tcp_with_bind, connect_via_proxy_chain, OutboundBind,
    ProxyCredentials, ProxyEndpoint, ProxyStream, ProxyTarget,
};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use url::Url;
use uuid::Uuid;

use crate::engine::CredentialStore;

/// Maximum accepted DNS wire message size (64 KiB, RFC 1035 TCP framing limit).
pub const MAX_DNS_MESSAGE_BYTES: usize = 65_535;
/// RCODE 2 = Server Failure (SERVFAIL).
pub const RCODE_SERVFAIL: u8 = 2;
/// RCODE 5 = Query Refused (used when `route_via` is `Target::Block`).
pub const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Error)]
pub enum DnsQueryError {
    #[error("DNS server blocked by rule")]
    Blocked,
    #[error("DNS query timed out after {0:?}")]
    Timeout(Duration),
    #[error("invalid DNS query or response: {0}")]
    Protocol(String),
    #[error("DNS route error: {0}")]
    Route(String),
    #[error("DNS transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DNS TLS error: {0}")]
    Tls(String),
    #[error("DNS HTTP/DoH error: {0}")]
    Http(String),
}

/// Builds a minimal RFC 1035 `IN A` query wire packet for `domain`.
pub fn build_a_query(domain: &str, tx_id: u16) -> Result<Vec<u8>, DnsQueryError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(DnsQueryError::Protocol(format!(
            "invalid domain name `{domain}`"
        )));
    }
    let mut pkt = Vec::with_capacity(trimmed.len() + 18);
    // Header (12 bytes): ID, RD=1, QDCOUNT=1
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // flags: RD
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsQueryError::Protocol(format!(
                "invalid DNS label `{label}`"
            )));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    Ok(pkt)
}

/// Synthesizes a valid DNS error response (e.g. `RCODE_REFUSED` or `RCODE_SERVFAIL`) echoing the query header/question.
pub fn build_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    if query.len() < 12 {
        return vec![0, 0, 0x81, 0x80 | (rcode & 0x0f), 0, 0, 0, 0, 0, 0, 0, 0];
    }
    let q_end = skip_question_section(query, 12).unwrap_or(12);
    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&query[..q_end]);
    // Set QR=1, keep RD bit from query, set RA=1 and desired RCODE.
    let rd = query[2] & 0x01;
    resp[2] = 0x80 | rd;
    resp[3] = 0x80 | (rcode & 0x0f);
    resp[4] = query[4];
    resp[5] = query[5];
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    resp
}

/// Returns the 4-bit `RCODE` from a DNS response packet.
pub fn get_rcode(resp: &[u8]) -> Option<u8> {
    if resp.len() < 12 {
        return None;
    }
    Some(resp[3] & 0x0f)
}

/// Extracts the first `A` (IPv4) or `AAAA` (IPv6) address from the Answer section of a DNS response.
pub fn extract_first_answer_ip(resp: &[u8]) -> Option<IpAddr> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_question_section(resp, off)?;
    }
    for _ in 0..ancount {
        off = skip_name(resp, off)?;
        if off + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            return None;
        }
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                return Some(IpAddr::V4(Ipv4Addr::new(
                    resp[off],
                    resp[off + 1],
                    resp[off + 2],
                    resp[off + 3],
                )));
            }
            if rtype == 28 && rdlen == 16 {
                let bytes: [u8; 16] = resp[off..off + 16].try_into().ok()?;
                return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
        }
        off += rdlen;
    }
    None
}

fn skip_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0u8;
    loop {
        if off >= pkt.len() || jumps > 16 {
            return None;
        }
        let len = pkt[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            return Some(off + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        off += 1 + usize::from(len);
        jumps += 1;
    }
}

fn skip_question_section(pkt: &[u8], off: usize) -> Option<usize> {
    let after_name = skip_name(pkt, off)?;
    if after_name + 4 > pkt.len() {
        return None;
    }
    Some(after_name + 4)
}

/// Resolves a raw DNS wire query through `server`, honoring `server.route_via`.
pub async fn resolve_dns_query(
    server: &DnsServer,
    query: &[u8],
    cfg: &Config,
    credentials: &dyn CredentialStore,
    total_timeout: Duration,
) -> Result<Vec<u8>, DnsQueryError> {
    if query.len() < 12 || query.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(DnsQueryError::Protocol(
            "DNS query length out of range".into(),
        ));
    }
    if matches!(server.route_via, Target::Block) {
        return Err(DnsQueryError::Blocked);
    }

    let fut = async {
        match server.kind {
            DnsKind::Udp => {
                // Never leak raw UDP when routing via a Proxy/Chain; upgrade transparently to TCP/53.
                if matches!(server.route_via, Target::Proxy(_)) {
                    resolve_tcp(server, query, cfg, credentials, total_timeout).await
                } else {
                    resolve_udp(server, query).await
                }
            }
            DnsKind::Tcp => resolve_tcp(server, query, cfg, credentials, total_timeout).await,
            DnsKind::Dot => resolve_dot(server, query, cfg, credentials, total_timeout).await,
            DnsKind::Doh => resolve_doh(server, query, cfg, credentials, total_timeout).await,
        }
    };

    timeout(total_timeout, fut)
        .await
        .map_err(|_| DnsQueryError::Timeout(total_timeout))?
}

/// Health-checks a configured [`DnsServer`] by resolving `test_domain` (`A` record) and reporting latency.
pub async fn test_dns_server(
    server: &DnsServer,
    test_domain: &str,
    cfg: &Config,
    credentials: &dyn CredentialStore,
    total_timeout: Duration,
) -> DnsHealth {
    let checked_at = Utc::now();
    let tx_id = 0x51a7;
    let query = match build_a_query(test_domain, tx_id) {
        Ok(q) => q,
        Err(err) => {
            return DnsHealth {
                ok: false,
                latency_ms: None,
                resolved_ip: None,
                error: Some(err.to_string()),
                checked_at,
            };
        }
    };
    let start = Instant::now();
    match resolve_dns_query(server, &query, cfg, credentials, total_timeout).await {
        Ok(resp) => {
            let latency_ms = Some(start.elapsed().as_millis() as u64);
            let rcode = get_rcode(&resp).unwrap_or(0xff);
            if rcode != 0 {
                return DnsHealth {
                    ok: false,
                    latency_ms,
                    resolved_ip: None,
                    error: Some(format!("DNS server returned RCODE {rcode}")),
                    checked_at,
                };
            }
            let ip = extract_first_answer_ip(&resp).map(|a| a.to_string());
            DnsHealth {
                ok: true,
                latency_ms,
                resolved_ip: ip,
                error: None,
                checked_at,
            }
        }
        Err(err) => DnsHealth {
            ok: false,
            latency_ms: None,
            resolved_ip: None,
            error: Some(err.to_string()),
            checked_at,
        },
    }
}

async fn resolve_udp(server: &DnsServer, query: &[u8]) -> Result<Vec<u8>, DnsQueryError> {
    let ip: IpAddr = server
        .endpoint
        .trim()
        .trim_matches(['[', ']'])
        .parse()
        .map_err(|_| {
            DnsQueryError::Protocol(format!("invalid UDP DNS IP `{}`", server.endpoint))
        })?;
    let dst = SocketAddr::new(ip, server.effective_port());
    let sock = match &server.route_via {
        Target::Direct => {
            let bind_addr: SocketAddr = if dst.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            UdpSocket::bind(bind_addr).await?
        }
        Target::Adapter(adapter_id) => {
            let info = pb_procinfo::resolve_network_adapter(adapter_id)
                .ok_or_else(|| DnsQueryError::Route(format!("adapter `{adapter_id}` not found")))?;
            let bind = OutboundBind::from_adapter(&info).map_err(DnsQueryError::Route)?;
            create_bound_udp_socket(dst.is_ipv6(), &bind)?
        }
        Target::Proxy(_) => unreachable!("UDP via proxy is upgraded to TCP"),
        Target::Block => return Err(DnsQueryError::Blocked),
    };

    sock.send_to(query, dst).await?;
    let mut buf = vec![0u8; 4096];
    let (n, _from) = sock.recv_from(&mut buf).await?;
    buf.truncate(n);
    if buf.len() < 12 {
        return Err(DnsQueryError::Protocol("truncated UDP DNS reply".into()));
    }
    Ok(buf)
}

async fn open_stream_via_route(
    host: &str,
    port: u16,
    route_via: &Target,
    cfg: &Config,
    credentials: &dyn CredentialStore,
    io_timeout: Duration,
) -> Result<ProxyStream, DnsQueryError> {
    match route_via {
        Target::Block => Err(DnsQueryError::Blocked),
        Target::Direct => {
            let s = connect_tcp_with_bind(host, port, None, io_timeout)
                .await
                .map_err(|e| DnsQueryError::Route(e.to_string()))?;
            Ok(ProxyStream::new(s, Vec::new()))
        }
        Target::Adapter(adapter_id) => {
            let info = pb_procinfo::resolve_network_adapter(adapter_id)
                .ok_or_else(|| DnsQueryError::Route(format!("adapter `{adapter_id}` not found")))?;
            let bind = OutboundBind::from_adapter(&info).map_err(DnsQueryError::Route)?;
            let s = if let Ok(ip) = host.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
                connect_socket_addr_with_bind(SocketAddr::new(ip, port), Some(&bind), io_timeout)
                    .await
            } else {
                connect_tcp_with_bind(host, port, Some(&bind), io_timeout).await
            }
            .map_err(|e| DnsQueryError::Route(e.to_string()))?;
            Ok(ProxyStream::new(s, Vec::new()))
        }
        Target::Proxy(proxy_id) => {
            let chain = build_proxy_chain(cfg, *proxy_id, credentials)?;
            let target = match host.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
                Ok(ip) => ProxyTarget::Ip(SocketAddr::new(ip, port)),
                Err(_) => ProxyTarget::Domain(host.trim().to_string(), port),
            };
            connect_via_proxy_chain(&chain, &target, io_timeout, io_timeout)
                .await
                .map_err(|e| DnsQueryError::Route(e.to_string()))
        }
    }
}

fn build_proxy_chain(
    cfg: &Config,
    entry_id: Uuid,
    credentials: &dyn CredentialStore,
) -> Result<Vec<ProxyEndpoint>, DnsQueryError> {
    let hops = cfg
        .resolve_proxy_chain(entry_id)
        .map_err(|e| DnsQueryError::Route(e.to_string()))?;
    let mut out = Vec::with_capacity(hops.len());
    for (idx, p) in hops.into_iter().enumerate() {
        let creds = p.username.as_ref().map(|u| ProxyCredentials {
            username: u.clone(),
            password: p
                .credential_key
                .as_deref()
                .and_then(|k| credentials.get_password(k))
                .unwrap_or_default(),
        });
        let outbound_bind = if idx == 0 {
            match p.adapter_id.as_deref() {
                Some(adapter_id) if !p.is_local_loopback() => {
                    let info =
                        pb_procinfo::resolve_network_adapter(adapter_id).ok_or_else(|| {
                            DnsQueryError::Route(format!("adapter `{adapter_id}` not found"))
                        })?;
                    Some(OutboundBind::from_adapter(&info).map_err(DnsQueryError::Route)?)
                }
                _ => None,
            }
        } else {
            None
        };
        out.push(ProxyEndpoint {
            kind: p.kind,
            host: p.host.trim().to_string(),
            port: p.port,
            credentials: creds,
            outbound_bind,
        });
    }
    Ok(out)
}

async fn exchange_dns_tcp<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>, DnsQueryError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len())
        .map_err(|_| DnsQueryError::Protocol("DNS query exceeds 65535 bytes".into()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len < 12 {
        return Err(DnsQueryError::Protocol("truncated TCP DNS response".into()));
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

async fn resolve_tcp(
    server: &DnsServer,
    query: &[u8],
    cfg: &Config,
    credentials: &dyn CredentialStore,
    io_timeout: Duration,
) -> Result<Vec<u8>, DnsQueryError> {
    let host = server.endpoint.trim().trim_matches(['[', ']']);
    let mut stream = open_stream_via_route(
        host,
        server.effective_port(),
        &server.route_via,
        cfg,
        credentials,
        io_timeout,
    )
    .await?;
    exchange_dns_tcp(&mut stream, query).await
}

async fn resolve_dot(
    server: &DnsServer,
    query: &[u8],
    cfg: &Config,
    credentials: &dyn CredentialStore,
    io_timeout: Duration,
) -> Result<Vec<u8>, DnsQueryError> {
    let host = server.endpoint.trim().trim_matches(['[', ']']);
    let sni = server
        .tls_server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(host);
    let tcp = open_stream_via_route(
        host,
        server.effective_port(),
        &server.route_via,
        cfg,
        credentials,
        io_timeout,
    )
    .await?;
    let native = native_tls::TlsConnector::new().map_err(|e| DnsQueryError::Tls(e.to_string()))?;
    let connector = tokio_native_tls::TlsConnector::from(native);
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| DnsQueryError::Tls(e.to_string()))?;
    exchange_dns_tcp(&mut tls, query).await
}

async fn resolve_doh(
    server: &DnsServer,
    query: &[u8],
    cfg: &Config,
    credentials: &dyn CredentialStore,
    io_timeout: Duration,
) -> Result<Vec<u8>, DnsQueryError> {
    let parsed = Url::parse(server.endpoint.trim())
        .map_err(|e| DnsQueryError::Http(format!("invalid DoH URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(DnsQueryError::Http("DoH URL must use https://".into()));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| DnsQueryError::Http("DoH URL missing host".into()))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = server.port.or_else(|| parsed.port()).unwrap_or(443);
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let sni = server
        .tls_server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host);

    let tcp =
        open_stream_via_route(&host, port, &server.route_via, cfg, credentials, io_timeout).await?;
    let native = native_tls::TlsConnector::new().map_err(|e| DnsQueryError::Tls(e.to_string()))?;
    let connector = tokio_native_tls::TlsConnector::from(native);
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| DnsQueryError::Tls(e.to_string()))?;

    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req_hdr = format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    tls.write_all(req_hdr.as_bytes()).await?;
    tls.write_all(query).await?;
    tls.flush().await?;

    let mut raw = Vec::with_capacity(1024);
    tls.read_to_end(&mut raw).await?;
    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| DnsQueryError::Http("incomplete HTTP response from DoH server".into()))?;
    let headers = String::from_utf8_lossy(&raw[..hdr_end]);
    let status_line = headers.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(DnsQueryError::Http(format!(
            "DoH server returned HTTP {status} ({status_line})"
        )));
    }
    let body = raw[hdr_end + 4..].to_vec();
    if body.len() < 12 {
        return Err(DnsQueryError::Protocol("truncated DoH DNS reply".into()));
    }
    if body.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(DnsQueryError::Protocol("DoH DNS reply too large".into()));
    }
    // Decode chunked transfer-encoding if the DoH server ignored `Connection: close` framing.
    let lower = headers.to_ascii_lowercase();
    let payload = if lower.contains("transfer-encoding: chunked") {
        decode_chunked(&body)?
    } else {
        body
    };
    Ok(payload)
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, DnsQueryError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let line_end = input[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| DnsQueryError::Http("malformed chunked DoH body".into()))?;
        let size_str = std::str::from_utf8(&input[pos..pos + line_end])
            .map_err(|_| DnsQueryError::Http("invalid chunk size encoding".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| DnsQueryError::Http("invalid chunk size hex".into()))?;
        pos += line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > input.len() {
            return Err(DnsQueryError::Http("truncated chunked DoH body".into()));
        }
        out.extend_from_slice(&input[pos..pos + size]);
        pos += size + 2; // skip trailing CRLF
    }
    Ok(out)
}

fn create_bound_udp_socket(is_v6: bool, bind: &OutboundBind) -> Result<UdpSocket, DnsQueryError> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows::Win32::Networking::WinSock::{
            setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
            SOCKET_ERROR,
        };
        let raw = SOCKET(sock.as_raw_socket() as usize);
        if !is_v6 {
            if let Some(idx) = bind.if_index_v4.filter(|&i| i > 0) {
                let val_be = idx.to_be().to_ne_bytes();
                let rc = unsafe { setsockopt(raw, IPPROTO_IP.0, IP_UNICAST_IF, Some(&val_be)) };
                if rc == SOCKET_ERROR {
                    return Err(DnsQueryError::Io(std::io::Error::last_os_error()));
                }
            }
        } else if let Some(idx) = bind.if_index_v6.filter(|&i| i > 0) {
            let val_host = idx.to_ne_bytes();
            let rc = unsafe { setsockopt(raw, IPPROTO_IPV6.0, IPV6_UNICAST_IF, Some(&val_host)) };
            if rc == SOCKET_ERROR {
                return Err(DnsQueryError::Io(std::io::Error::last_os_error()));
            }
        }
    }
    if !is_v6 {
        let local = bind.local_v4.unwrap_or(Ipv4Addr::UNSPECIFIED);
        sock.bind(&SocketAddr::new(IpAddr::V4(local), 0).into())?;
    } else {
        let local = bind.local_v6.unwrap_or(Ipv6Addr::UNSPECIFIED);
        sock.bind(&SocketAddr::new(IpAddr::V6(local), 0).into())?;
    }
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::InMemoryCredentials;
    use pb_core::{Proxy, ProxyKind};
    use tokio::net::TcpListener;

    fn mock_a_response(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let q_end = skip_question_section(query, 12).unwrap_or(query.len());
        let mut resp = Vec::with_capacity(q_end + 16);
        resp.extend_from_slice(&query[..q_end]);
        resp[2] = 0x81;
        resp[3] = 0x80; // NOERROR
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
                        // Pointer to question name (0xC00C), TYPE A, CLASS IN, TTL 60, RDLEN 4, IP
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        ]);
        resp.extend_from_slice(&ip.octets());
        resp
    }

    #[tokio::test]
    async fn dns_udp_tcp_block_and_proxy_upgrade_work() {
        let creds = InMemoryCredentials::default();
        let cfg = Config::default();

        // 1. Mock UDP DNS server.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let reply = mock_a_response(&buf[..n], Ipv4Addr::new(93, 184, 216, 34));
                let _ = udp_srv.send_to(&reply, peer).await;
            }
        });

        let udp_dns = DnsServer {
            id: Uuid::new_v4(),
            name: "Local UDP".into(),
            kind: DnsKind::Udp,
            endpoint: "127.0.0.1".into(),
            port: Some(udp_addr.port()),
            tls_server_name: None,
            route_via: Target::Direct,
        };
        let h_udp = test_dns_server(
            &udp_dns,
            "example.com",
            &cfg,
            &creds,
            Duration::from_secs(2),
        )
        .await;
        assert!(h_udp.ok, "expected UDP ok: {h_udp:?}");
        assert_eq!(h_udp.resolved_ip.as_deref(), Some("93.184.216.34"));

        // 2. Mock TCP DNS server reached via mock SOCKS5 (verifies UDP->TCP upgrade over proxy!).
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_srv.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = tcp_srv.accept().await {
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).await.is_ok() {
                    let len = u16::from_be_bytes(hdr) as usize;
                    let mut q = vec![0u8; len];
                    if s.read_exact(&mut q).await.is_ok() {
                        let reply = mock_a_response(&q, Ipv4Addr::new(1, 2, 3, 4));
                        let rlen = (reply.len() as u16).to_be_bytes();
                        let _ = s.write_all(&rlen).await;
                        let _ = s.write_all(&reply).await;
                    }
                }
            }
        });

        let socks = pb_proxy::mock_server::start_mock_socks5("127.0.0.1:0", None, Some(tcp_addr))
            .await
            .unwrap();
        let proxy_id = Uuid::new_v4();
        let mut cfg_proxy = Config::default();
        cfg_proxy.proxies.push(Proxy {
            id: proxy_id,
            name: "s".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: socks.addr.port(),
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        let proxied_udp_dns = DnsServer {
            id: Uuid::new_v4(),
            name: "Proxied UDP->TCP".into(),
            kind: DnsKind::Udp,
            endpoint: "127.0.0.1".into(),
            port: Some(tcp_addr.port()),
            tls_server_name: None,
            route_via: Target::Proxy(proxy_id),
        };
        let h_px = test_dns_server(
            &proxied_udp_dns,
            "example.org",
            &cfg_proxy,
            &creds,
            Duration::from_secs(3),
        )
        .await;
        assert!(h_px.ok, "expected proxied DNS ok: {h_px:?}");
        assert_eq!(h_px.resolved_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(socks.recorded().len(), 1);

        // 3. Block target returns Blocked + REFUSED wire helper.
        let blocked = DnsServer {
            route_via: Target::Block,
            ..udp_dns
        };
        let q = build_a_query("example.com", 0x1234).unwrap();
        let err = resolve_dns_query(&blocked, &q, &cfg, &creds, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(err, DnsQueryError::Blocked));
        let refused = build_error_response(&q, RCODE_REFUSED);
        assert_eq!(get_rcode(&refused), Some(RCODE_REFUSED));
    }
}
