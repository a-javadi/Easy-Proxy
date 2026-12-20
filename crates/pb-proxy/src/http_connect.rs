//! Async HTTP CONNECT tunnel client with optional Basic authentication.
//!
//! Carefully preserves any server bytes arriving in the same TCP segment immediately
//! after the `\r\n\r\n` header terminator via `ProxyStream`.

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{ProxyCredentials, ProxyError, ProxyStream, ProxyTarget};

pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Incremental parse outcome for an HTTP `CONNECT` proxy response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpConnectParse<'a> {
    Complete {
        status: u16,
        reason: String,
        leftover: &'a [u8],
    },
    NeedMoreData,
}

/// Parses an HTTP/1.x status line (without trailing `\n`) into `(status_code, reason_phrase)`.
pub fn parse_connect_status_line(status_line: &[u8]) -> Result<(u16, String), ProxyError> {
    let status_str = std::str::from_utf8(status_line)
        .map_err(|_| ProxyError::HttpProtocol("non-UTF-8 HTTP status line".into()))?
        .trim_end_matches('\r');

    let mut parts = status_str.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| ProxyError::HttpProtocol("missing HTTP version".into()))?;
    if version.len() != 8
        || !version.starts_with("HTTP/1.")
        || !version.as_bytes()[7].is_ascii_digit()
    {
        return Err(ProxyError::HttpProtocol(format!(
            "unexpected HTTP version `{version}`"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| ProxyError::HttpProtocol("missing HTTP status code".into()))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::HttpProtocol(format!(
            "invalid HTTP status code `{code_str}`"
        )));
    }
    let status: u16 = code_str
        .parse()
        .map_err(|_| ProxyError::HttpProtocol(format!("invalid HTTP status code `{code_str}`")))?;
    if !(100..=999).contains(&status) {
        return Err(ProxyError::HttpProtocol(format!(
            "HTTP status code out of range `{code_str}`"
        )));
    }
    let reason = parts.next().unwrap_or("").to_string();
    Ok((status, reason))
}

/// Parses a buffered HTTP `CONNECT` proxy response, bounding header size to `MAX_RESPONSE_HEADER_BYTES`
/// and returning any pipelined bytes following `\r\n\r\n`.
pub fn parse_connect_response(buf: &[u8]) -> Result<HttpConnectParse<'_>, ProxyError> {
    let scan_limit = buf.len().min(MAX_RESPONSE_HEADER_BYTES.saturating_add(4));
    let Some(header_end) = find_header_end(&buf[..scan_limit]) else {
        if buf.len() >= MAX_RESPONSE_HEADER_BYTES {
            return Err(ProxyError::HttpProtocol(
                "HTTP CONNECT response headers exceeded 16 KiB".into(),
            ));
        }
        return Ok(HttpConnectParse::NeedMoreData);
    };

    if header_end > MAX_RESPONSE_HEADER_BYTES {
        return Err(ProxyError::HttpProtocol(
            "HTTP CONNECT response headers exceeded 16 KiB".into(),
        ));
    }

    let header_bytes = &buf[..header_end];
    let leftover = &buf[header_end + 4..];

    let status_line = header_bytes
        .split(|&b| b == b'\n')
        .next()
        .ok_or_else(|| ProxyError::HttpProtocol("empty HTTP CONNECT response".into()))?;
    let (status, reason) = parse_connect_status_line(status_line)?;

    Ok(HttpConnectParse::Complete {
        status,
        reason,
        leftover,
    })
}

/// Performs an HTTP `CONNECT` handshake over any async stream and returns any trailing
/// server bytes read in the same segment immediately after `\r\n\r\n`.
pub async fn handshake_raw<S>(
    stream: &mut S,
    target: &ProxyTarget,
    credentials: Option<&ProxyCredentials>,
) -> Result<Vec<u8>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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

    let (status, reason, leftover) = loop {
        match parse_connect_response(&buf)? {
            HttpConnectParse::Complete {
                status,
                reason,
                leftover,
            } => break (status, reason, leftover.to_vec()),
            HttpConnectParse::NeedMoreData => {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(ProxyError::HttpProtocol(
                        "proxy closed connection before completing HTTP CONNECT headers".into(),
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        }
    };

    if !(200..300).contains(&status) {
        return Err(ProxyError::HttpConnectRejected { status, reason });
    }

    Ok(leftover)
}

pub async fn handshake(
    mut stream: tokio::net::TcpStream,
    target: &ProxyTarget,
    credentials: Option<&ProxyCredentials>,
) -> Result<ProxyStream, ProxyError> {
    let leftover = handshake_raw(&mut stream, target, credentials).await?;
    Ok(ProxyStream::new(stream, leftover))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_valid_and_rejected_http_connect_responses() {
        let ok = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\nHELLO";
        assert_eq!(
            parse_connect_response(ok).unwrap(),
            HttpConnectParse::Complete {
                status: 200,
                reason: "Connection Established".into(),
                leftover: b"HELLO",
            }
        );

        let rejected = b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n";
        assert_eq!(
            parse_connect_response(rejected).unwrap(),
            HttpConnectParse::Complete {
                status: 407,
                reason: "Proxy Authentication Required".into(),
                leftover: b"",
            }
        );

        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 OK\r\n").unwrap(),
            HttpConnectParse::NeedMoreData
        );
    }

    #[test]
    fn rejects_malformed_status_lines_and_oversized_headers() {
        assert!(parse_connect_status_line(b"HTTP/1.x 200 OK").is_err());
        assert!(parse_connect_status_line(b"HTTP/2.0 200 OK").is_err());
        assert!(parse_connect_status_line(b"HTTP/1.1 +200 OK").is_err());
        assert!(parse_connect_status_line(b"HTTP/1.1 000 OK").is_err());
        assert!(parse_connect_status_line(b"HTTP/1.1 20 OK").is_err());
        assert!(parse_connect_status_line(b"HTTP/1.1 2000 OK").is_err());
        assert!(parse_connect_status_line(b"HTTP/1.1 200 \xFF\xFE").is_err());

        let huge = vec![b'A'; MAX_RESPONSE_HEADER_BYTES];
        assert!(matches!(
            parse_connect_response(&huge),
            Err(ProxyError::HttpProtocol(_))
        ));
    }

    proptest! {
        #[test]
        fn http_connect_parsers_never_panic_on_arbitrary_bytes(
            data in proptest::collection::vec(any::<u8>(), 0..2048),
        ) {
            let _ = parse_connect_status_line(&data);
            if let Ok(HttpConnectParse::Complete { status, leftover, .. }) = parse_connect_response(&data) {
                prop_assert!((100..=999).contains(&status));
                prop_assert!(leftover.len() <= data.len());
            }
        }

        #[test]
        fn http_connect_preserves_arbitrary_leftover_bytes(
            status in 100u16..=599,
            reason in "[a-zA-Z0-9 -]{0,24}",
            leftover in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut resp = format!("HTTP/1.1 {status} {reason}\r\nX-Test: 1\r\n\r\n").into_bytes();
            let header_bytes = resp.len();
            resp.extend_from_slice(&leftover);

            for cut in 0..header_bytes {
                if let Ok(parsed) = parse_connect_response(&resp[..cut]) {
                    prop_assert_eq!(parsed, HttpConnectParse::NeedMoreData);
                }
            }

            let parsed = parse_connect_response(&resp).unwrap();
            prop_assert_eq!(
                parsed,
                HttpConnectParse::Complete {
                    status,
                    reason,
                    leftover: leftover.as_slice(),
                }
            );
        }
    }
}
