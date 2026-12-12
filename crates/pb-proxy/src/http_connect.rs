//! Async HTTP CONNECT tunnel client with optional Basic authentication.
//!
//! Carefully preserves any server bytes arriving in the same TCP segment immediately
//! after the `\r\n\r\n` header terminator via `ProxyStream`.

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{ProxyCredentials, ProxyError, ProxyStream, ProxyTarget};

const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

pub async fn handshake(
    mut stream: TcpStream,
    target: &ProxyTarget,
    credentials: Option<&ProxyCredentials>,
) -> Result<ProxyStream, ProxyError> {
    let authority = target.to_authority();
    if authority.contains('\r') || authority.contains('\n') || authority.contains(' ') {
        return Err(ProxyError::InvalidTarget(authority));
    }

    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(creds) = credentials {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", creds.username, creds.password));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_RESPONSE_HEADER_BYTES {
            return Err(ProxyError::HttpProtocol(
                "HTTP CONNECT response headers exceeded 16 KiB".into(),
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(ProxyError::HttpProtocol(
                "proxy closed connection before completing HTTP CONNECT headers".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();

    let status_line = header_bytes
        .split(|&b| b == b'\n')
        .next()
        .ok_or_else(|| ProxyError::HttpProtocol("empty HTTP CONNECT response".into()))?;
    let status_str = std::str::from_utf8(status_line)
        .map_err(|_| ProxyError::HttpProtocol("non-UTF-8 HTTP status line".into()))?
        .trim_end_matches('\r');

    let mut parts = status_str.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| ProxyError::HttpProtocol("missing HTTP version".into()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ProxyError::HttpProtocol(format!(
            "unexpected HTTP version `{version}`"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| ProxyError::HttpProtocol("missing HTTP status code".into()))?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| ProxyError::HttpProtocol(format!("invalid HTTP status code `{code_str}`")))?;
    let reason = parts.next().unwrap_or("").to_string();

    if !(200..300).contains(&status) {
        return Err(ProxyError::HttpConnectRejected { status, reason });
    }

    Ok(ProxyStream::new(stream, leftover))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
