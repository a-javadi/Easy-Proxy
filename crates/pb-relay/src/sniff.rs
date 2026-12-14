//! Read-only plaintext domain sniffing for TLS ClientHello (SNI) and plain HTTP `Host` (Section 9.4).
//!
//! Hard rules:
//! - Strictly read-only inspection; payloads are never modified or decrypted.
//! - Strictly bounds-checked; never panics on malformed or truncated inputs.
//! - Supports multi-segment ClientHello (up to 16 KiB, e.g. post-quantum key shares).
//! - Ports in `skip_ports` connect immediately without waiting.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Maximum bytes buffered while sniffing a ClientHello or HTTP request header (16 KiB).
pub const MAX_SNIFF_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus {
    Found(String),
    NeedMoreData,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub domain: Option<String>,
    /// All bytes peeked from the client socket; must be replayed unchanged to upstream after handshake.
    pub peeked: Vec<u8>,
}

/// Peeks the first client bytes from `stream` (unless `dst_port` is in `skip_ports`)
/// up to `max_wait` and `MAX_SNIFF_BYTES`, returning the detected domain (if any) plus all
/// buffered bytes for exact replay.
pub async fn sniff_domain(
    stream: &mut TcpStream,
    dst_port: u16,
    max_wait: Duration,
    skip_ports: &[u16],
) -> SniffResult {
    if skip_ports.contains(&dst_port) || max_wait.is_zero() {
        return SniffResult {
            domain: None,
            peeked: Vec::new(),
        };
    }

    let deadline = Instant::now() + max_wait;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || buf.len() >= MAX_SNIFF_BYTES {
            break;
        }
        let max_read = chunk.len().min(MAX_SNIFF_BYTES - buf.len());
        match timeout(remaining, stream.read(&mut chunk[..max_read])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                match inspect_buffer(&buf) {
                    ParseStatus::Found(domain) => {
                        return SniffResult {
                            domain: Some(domain),
                            peeked: buf,
                        };
                    }
                    ParseStatus::NotFound => {
                        return SniffResult {
                            domain: None,
                            peeked: buf,
                        };
                    }
                    ParseStatus::NeedMoreData => continue,
                }
            }
        }
    }

    // Final best-effort parse on whatever we buffered before timeout/EOF.
    let domain = match inspect_buffer(&buf) {
        ParseStatus::Found(d) => Some(d),
        _ => None,
    };
    SniffResult {
        domain,
        peeked: buf,
    }
}

/// Inspects a partial or complete first-flight buffer for TLS SNI or HTTP Host.
pub fn inspect_buffer(buf: &[u8]) -> ParseStatus {
    if buf.is_empty() {
        return ParseStatus::NeedMoreData;
    }
    // Check TLS handshake record (content_type == 0x16)
    if buf[0] == 0x16 {
        return parse_tls_sni(buf);
    }
    // Otherwise check plain HTTP request
    parse_http_host(buf)
}

/// Parses the SNI `host_name` extension (`0x0000`) from a TLS ClientHello record.
/// Strictly bounds-checked and handles fragmented/multi-segment ClientHello records.
pub fn parse_tls_sni(data: &[u8]) -> ParseStatus {
    // TLS record header is 5 bytes: type(1) + version(2) + length(2)
    if data.len() < 5 {
        return ParseStatus::NeedMoreData;
    }
    if data[0] != 0x16 {
        return ParseStatus::NotFound;
    }
    // Record version: 0x03 0x00..=0x03 (SSL 3.0 through TLS 1.3 compatibility)
    if data[1] != 0x03 || data[2] > 0x04 {
        return ParseStatus::NotFound;
    }
    let record_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    if !(4..=MAX_SNIFF_BYTES).contains(&record_len) {
        return ParseStatus::NotFound;
    }

    let payload = &data[5..];
    // Handshake header: msg_type(1) + length(3)
    if payload.len() < 4 {
        return ParseStatus::NeedMoreData;
    }
    if payload[0] != 0x01 {
        // Not a ClientHello
        return ParseStatus::NotFound;
    }
    let hs_len =
        (usize::from(payload[1]) << 16) | (usize::from(payload[2]) << 8) | usize::from(payload[3]);

    // If the ClientHello spans multiple TLS records or TCP segments, reassemble across record boundaries.
    let hs_body = match extract_handshake_bytes(data, hs_len) {
        ExtractHs::Complete(body) => body,
        ExtractHs::NeedMore => return ParseStatus::NeedMoreData,
        ExtractHs::Invalid => return ParseStatus::NotFound,
    };

    parse_client_hello_body(&hs_body)
}

enum ExtractHs {
    Complete(Vec<u8>),
    NeedMore,
    Invalid,
}

fn extract_handshake_bytes(data: &[u8], expected_body_len: usize) -> ExtractHs {
    if expected_body_len > MAX_SNIFF_BYTES {
        return ExtractHs::Invalid;
    }
    let total_needed = 4usize.saturating_add(expected_body_len);
    let mut assembled = Vec::with_capacity(total_needed.min(4096));
    let mut pos = 0usize;

    while assembled.len() < total_needed {
        if data.len().saturating_sub(pos) < 5 {
            return ExtractHs::NeedMore;
        }
        if data[pos] != 0x16 || data[pos + 1] != 0x03 || data[pos + 2] > 0x04 {
            return ExtractHs::Invalid;
        }
        let rec_len = usize::from(u16::from_be_bytes([data[pos + 3], data[pos + 4]]));
        if rec_len == 0 || rec_len > MAX_SNIFF_BYTES {
            return ExtractHs::Invalid;
        }
        let rec_start = pos + 5;
        let Some(rec_end) = rec_start.checked_add(rec_len) else {
            return ExtractHs::Invalid;
        };
        if rec_end > data.len() {
            return ExtractHs::NeedMore;
        }
        assembled.extend_from_slice(&data[rec_start..rec_end]);
        pos = rec_end;
    }

    if assembled.len() < total_needed {
        return ExtractHs::NeedMore;
    }
    ExtractHs::Complete(assembled[4..total_needed].to_vec())
}

fn parse_client_hello_body(body: &[u8]) -> ParseStatus {
    // client_version(2) + random(32) = 34 bytes
    let mut pos = 34usize;
    if body.len() < pos + 1 {
        return ParseStatus::NotFound;
    }

    // session_id
    let sid_len = usize::from(body[pos]);
    pos += 1;
    if body.len() < pos + sid_len + 2 {
        return ParseStatus::NotFound;
    }
    pos += sid_len;

    // cipher_suites
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if cs_len == 0 || cs_len % 2 != 0 || body.len() < pos + cs_len + 1 {
        return ParseStatus::NotFound;
    }
    pos += cs_len;

    // compression_methods
    let comp_len = usize::from(body[pos]);
    pos += 1;
    if comp_len == 0 || body.len() < pos + comp_len {
        return ParseStatus::NotFound;
    }
    pos += comp_len;

    // extensions (optional)
    if pos == body.len() {
        return ParseStatus::NotFound;
    }
    if body.len() < pos + 2 {
        return ParseStatus::NotFound;
    }
    let ext_total_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = pos.saturating_add(ext_total_len).min(body.len());

    while ext_end.saturating_sub(pos) >= 4 {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        let Some(ext_payload_end) = pos.checked_add(ext_len) else {
            return ParseStatus::NotFound;
        };
        if ext_payload_end > ext_end {
            return ParseStatus::NotFound;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let ext = &body[pos..ext_payload_end];
            if ext.len() < 2 {
                return ParseStatus::NotFound;
            }
            let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
            let mut ep = 2usize;
            let list_end = 2usize.saturating_add(list_len).min(ext.len());
            while list_end.saturating_sub(ep) >= 3 {
                let name_type = ext[ep];
                let name_len = usize::from(u16::from_be_bytes([ext[ep + 1], ext[ep + 2]]));
                ep += 3;
                let Some(name_end) = ep.checked_add(name_len) else {
                    return ParseStatus::NotFound;
                };
                if name_end > list_end {
                    return ParseStatus::NotFound;
                }
                if name_type == 0x00 {
                    if let Ok(name) = std::str::from_utf8(&ext[ep..name_end]) {
                        if let Some(clean) = sanitize_domain(name) {
                            return ParseStatus::Found(clean);
                        }
                    }
                }
                ep = name_end;
            }
            return ParseStatus::NotFound;
        }
        pos = ext_payload_end;
    }

    ParseStatus::NotFound
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

/// Parses the `Host:` header from a plain HTTP/1.x request.
pub fn parse_http_host(data: &[u8]) -> ParseStatus {
    // Check if data could match any HTTP method prefix.
    let mut could_match = false;
    let mut full_match = false;
    for m in HTTP_METHODS {
        if data.len() < m.len() {
            if m.starts_with(data) {
                could_match = true;
            }
        } else if data.starts_with(m) {
            full_match = true;
            break;
        }
    }
    if !full_match {
        return if could_match {
            ParseStatus::NeedMoreData
        } else {
            ParseStatus::NotFound
        };
    }

    let scan = &data[..data.len().min(MAX_SNIFF_BYTES.saturating_add(4))];
    let header_end = scan.windows(4).position(|w| w == b"\r\n\r\n");
    // Only inspect complete `\r\n`-terminated lines so a Host header split mid-domain across
    // TCP segments waits for the line terminator instead of returning a truncated domain or NotFound.
    let complete_slice = match header_end {
        Some(pos) => &scan[..pos],
        None => match scan.windows(2).rposition(|w| w == b"\r\n") {
            Some(last_crlf) => &scan[..last_crlf],
            None => &[],
        },
    };

    let mut start = 0usize;
    let mut first_line = true;
    while start <= complete_slice.len() {
        let rel_end = complete_slice[start..]
            .windows(2)
            .position(|w| w == b"\r\n");
        let (line, next_start) = match rel_end {
            Some(pos) => (&complete_slice[start..start + pos], start + pos + 2),
            None => (&complete_slice[start..], complete_slice.len() + 1),
        };
        if first_line {
            first_line = false;
        } else if let Some(colon) = line.iter().position(|&b| b == b':') {
            let key = &line[..colon];
            let val = &line[colon + 1..];
            if let Ok(key_str) = std::str::from_utf8(key) {
                if key_str.trim().eq_ignore_ascii_case("host") {
                    let Ok(val_str) = std::str::from_utf8(val) else {
                        return ParseStatus::NotFound;
                    };
                    let host_val = val_str.trim();
                    // Strip optional :port (unless IPv6 bracketed literal, which sanitize_domain rejects anyway)
                    let host_only = if host_val.starts_with('[') {
                        host_val
                    } else {
                        host_val
                            .rsplit_once(':')
                            .map(|(h, _)| h)
                            .unwrap_or(host_val)
                    };
                    if let Some(clean) = sanitize_domain(host_only) {
                        return ParseStatus::Found(clean);
                    }
                    return ParseStatus::NotFound;
                }
            }
        }
        start = next_start;
    }

    if header_end.is_some() || data.len() >= MAX_SNIFF_BYTES {
        ParseStatus::NotFound
    } else {
        ParseStatus::NeedMoreData
    }
}

/// Validates and lowercases a sniffed domain name; rejects IP literals, control chars,
/// whitespace, or oversized strings.
fn sanitize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() || trimmed.starts_with('[') {
        return None;
    }
    if !trimmed.contains('.') {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// Builds a valid TLS 1.2/1.3 ClientHello with the given SNI and optional padding extension
    /// (to test large post-quantum multi-segment ClientHello messages).
    pub(crate) fn build_test_client_hello(sni: &str, padding_bytes: usize) -> Vec<u8> {
        let mut extensions = Vec::new();
        // SNI extension (0x0000)
        if !sni.is_empty() {
            let name = sni.as_bytes();
            let list_len = 3 + name.len();
            let ext_len = 2 + list_len;
            extensions.extend_from_slice(&0x0000u16.to_be_bytes());
            extensions.extend_from_slice(&(ext_len as u16).to_be_bytes());
            extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
            extensions.push(0x00); // host_name
            extensions.extend_from_slice(&(name.len() as u16).to_be_bytes());
            extensions.extend_from_slice(name);
        }
        // Optional padding extension (0x0015) placed BEFORE or AFTER SNI
        if padding_bytes > 0 {
            let mut padded = Vec::new();
            padded.extend_from_slice(&0x0015u16.to_be_bytes());
            padded.extend_from_slice(&(padding_bytes as u16).to_be_bytes());
            padded.resize(padded.len() + padding_bytes, 0x00);
            padded.extend_from_slice(&extensions);
            extensions = padded;
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xAB; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression null
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn parses_tls_sni_and_handles_truncation() {
        let ch = build_test_client_hello("Example.COM", 0);
        assert_eq!(parse_tls_sni(&ch), ParseStatus::Found("example.com".into()));

        // Truncated ClientHello asks for more data
        assert_eq!(parse_tls_sni(&ch[..20]), ParseStatus::NeedMoreData);

        // Large post-quantum-style ClientHello (> 2500 bytes, SNI after 2200-byte padding)
        let big = build_test_client_hello("pq.cloudflare.com", 2200);
        assert_eq!(
            parse_tls_sni(&big),
            ParseStatus::Found("pq.cloudflare.com".into())
        );

        // No SNI (e.g. raw IP / ECH without outer SNI)
        let no_sni = build_test_client_hello("", 0);
        assert_eq!(parse_tls_sni(&no_sni), ParseStatus::NotFound);
    }

    #[test]
    fn parses_http_host_header() {
        let req =
            b"GET /generate_204 HTTP/1.1\r\nUser-Agent: curl\r\nHost: cp.cloudflare.com:80\r\n\r\n";
        assert_eq!(
            parse_http_host(req),
            ParseStatus::Found("cp.cloudflare.com".into())
        );

        // IP literal Host -> rejected (fallback to original IP)
        let ip_req = b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n";
        assert_eq!(parse_http_host(ip_req), ParseStatus::NotFound);

        // SSH banner (non-HTTP) -> NotFound immediately
        assert_eq!(
            parse_http_host(b"SSH-2.0-OpenSSH_9.0\r\n"),
            ParseStatus::NotFound
        );

        // Partial Host header split mid-domain across segments -> NeedMoreData (never premature Found/NotFound)
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nHost: ex"),
            ParseStatus::NeedMoreData
        );
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nHost: example.co"),
            ParseStatus::NeedMoreData
        );
        assert_eq!(
            parse_http_host(b"GET / HTTP/1.1\r\nUser-Agent: x\xFF\r\nHost: Example.COM\r\n\r\n"),
            ParseStatus::Found("example.com".into())
        );
    }

    #[tokio::test]
    async fn sniffs_multi_segment_client_hello_and_skips_ssh_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Multi-segment ClientHello (split in 2 writes)
        let ch = build_test_client_hello("split.example.org", 2000);
        let ch_clone = ch.clone();
        let client_task = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&ch_clone[..500]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            c.write_all(&ch_clone[500..]).await.unwrap();
        });

        let (mut srv, _) = listener.accept().await.unwrap();
        let res = sniff_domain(&mut srv, 443, Duration::from_millis(500), &[22]).await;
        client_task.await.unwrap();
        assert_eq!(res.domain.as_deref(), Some("split.example.org"));
        assert_eq!(res.peeked, ch);

        // 2. Skip port (22) returns immediately with 0 delay even when client sends nothing
        let _c2 = TcpStream::connect(addr).await.unwrap();
        let (mut srv2, _) = listener.accept().await.unwrap();
        let start = Instant::now();
        let res2 = sniff_domain(&mut srv2, 22, Duration::from_millis(500), &[22]).await;
        assert!(start.elapsed() < Duration::from_millis(50));
        assert!(res2.domain.is_none());
        assert!(res2.peeked.is_empty());
    }

    proptest! {
        #[test]
        fn parsers_never_panic_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..20480)) {
            for status in [parse_tls_sni(&data), parse_http_host(&data), inspect_buffer(&data)] {
                if let ParseStatus::Found(domain) = status {
                    prop_assert!(!domain.is_empty());
                    prop_assert!(domain.len() <= 253);
                    prop_assert!(domain.contains('.'));
                    prop_assert_eq!(&domain, &domain.to_ascii_lowercase());
                }
            }
        }

        #[test]
        fn tls_sni_roundtrips_with_padding_and_truncation(
            label1 in "[a-zA-Z0-9]{1,12}",
            label2 in "[a-zA-Z0-9]{1,12}",
            tld in prop_oneof![Just("com"), Just("org"), Just("net"), Just("io")],
            padding in 0usize..=4096,
            split_record in any::<bool>(),
        ) {
            let domain = format!("{label1}.{label2}.{tld}");
            let mut ch = build_test_client_hello(&domain, padding);

            if split_record && ch.len() > 25 {
                // Split the handshake payload across two TLS handshake records.
                let hs = ch[5..].to_vec();
                let split_at = 10.min(hs.len() - 1);
                let mut two_records = Vec::with_capacity(hs.len() + 10);
                two_records.push(0x16);
                two_records.extend_from_slice(&[0x03, 0x01]);
                two_records.extend_from_slice(&(split_at as u16).to_be_bytes());
                two_records.extend_from_slice(&hs[..split_at]);
                two_records.push(0x16);
                two_records.extend_from_slice(&[0x03, 0x03]);
                two_records.extend_from_slice(&((hs.len() - split_at) as u16).to_be_bytes());
                two_records.extend_from_slice(&hs[split_at..]);
                ch = two_records;
            }

            prop_assert_eq!(inspect_buffer(&ch), ParseStatus::Found(domain.to_ascii_lowercase()));
            let mid = ch.len() / 2;
            prop_assert_ne!(parse_tls_sni(&ch[..mid]), ParseStatus::Found(domain.to_ascii_lowercase()));
        }

        #[test]
        fn http_host_roundtrips_all_methods_and_truncation(
            method in prop_oneof![
                Just("GET "), Just("POST "), Just("HEAD "), Just("PUT "),
                Just("DELETE "), Just("OPTIONS "), Just("PATCH "), Just("CONNECT "),
            ],
            label in "[a-zA-Z0-9]{2,12}",
            tld in prop_oneof![Just("com"), Just("org"), Just("dev")],
            port in proptest::option::of(1u16..=65535),
        ) {
            let host = format!("{label}.{tld}");
            let host_hdr = match port {
                Some(p) => format!("{host}:{p}"),
                None => host.clone(),
            };
            let req = format!("{method}/path HTTP/1.1\r\nUser-Agent: fuzz\r\nHost: {host_hdr}\r\n\r\n");
            let bytes = req.as_bytes();
            prop_assert_eq!(inspect_buffer(bytes), ParseStatus::Found(host.to_ascii_lowercase()));

            // Truncate right before the `\r\n` terminating Host: -> must need more data.
            let host_line_end = req.find(&host_hdr).unwrap() + host_hdr.len();
            prop_assert_eq!(parse_http_host(&bytes[..host_line_end]), ParseStatus::NeedMoreData);
        }
    }
}
