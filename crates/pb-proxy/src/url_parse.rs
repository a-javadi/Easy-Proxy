//! Strict proxy URL parsing (`socks5://`, `socks5h://`, `http://`) and credential redaction.

use pb_core::{Proxy, ProxyKind};
use url::Url;
use uuid::Uuid;

use crate::{ProxyCredentials, ProxyError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyUrl {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub credentials: Option<ProxyCredentials>,
}

impl ParsedProxyUrl {
    /// Builds a `Proxy` config entry (never storing the password; `credential_key` is assigned
    /// by the caller once stored in the OS credential store).
    pub fn into_proxy(self, name: Option<String>) -> (Proxy, Option<ProxyCredentials>) {
        let id = Uuid::new_v4();
        let display = name.unwrap_or_else(|| format!("{}:{}", self.host, self.port));
        let username = self.credentials.as_ref().map(|c| c.username.clone());
        let proxy = Proxy {
            id,
            name: display,
            kind: self.kind,
            host: self.host,
            port: self.port,
            username,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        };
        (proxy, self.credentials)
    }
}

/// Parses a proxy URL such as `socks5://user:pass@127.0.0.1:10808`, `socks5h://[::1]:1080`,
/// or `http://proxy.corp:8080`.
pub fn parse_proxy_url(raw: &str) -> Result<ParsedProxyUrl, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidUrl("URL is empty".into()));
    }

    let parsed =
        Url::parse(trimmed).map_err(|e| ProxyError::InvalidUrl(format!("malformed URL: {e}")))?;

    let kind = match parsed.scheme().to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" => ProxyKind::Socks5,
        "http" => ProxyKind::Http,
        other => {
            return Err(ProxyError::InvalidUrl(format!(
                "unsupported scheme `{other}` (expected socks5, socks5h, or http)"
            )));
        }
    };

    let host_raw = parsed
        .host_str()
        .ok_or_else(|| ProxyError::InvalidUrl("missing host".into()))?;
    let host = host_raw.trim_matches(['[', ']']).to_string();
    if host.is_empty() {
        return Err(ProxyError::InvalidUrl("host is empty".into()));
    }

    let port = parsed
        .port()
        .ok_or_else(|| ProxyError::InvalidUrl("missing explicit port".into()))?;
    if port == 0 {
        return Err(ProxyError::InvalidUrl("port must be 1..=65535".into()));
    }

    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(ProxyError::InvalidUrl(
            "proxy URL must not contain a path".into(),
        ));
    }

    let credentials = if !parsed.username().is_empty() || parsed.password().is_some() {
        let user = percent_decode(parsed.username())?;
        let pass = match parsed.password() {
            Some(p) => percent_decode(p)?,
            None => String::new(),
        };
        Some(ProxyCredentials {
            username: user,
            password: pass,
        })
    } else {
        None
    };

    Ok(ParsedProxyUrl {
        kind,
        host,
        port,
        credentials,
    })
}

/// Redacts any embedded `user:pass@` credentials in a URL string before logging or display.
pub fn redact_url(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw.trim()) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("***");
            let _ = parsed.set_password(Some("***"));
            return parsed.to_string();
        }
    }
    // Fallback string redaction for malformed URLs that still contain `://...@`
    if let Some(scheme_end) = raw.find("://") {
        let rest = &raw[scheme_end + 3..];
        if let Some(at_pos) = rest.rfind('@') {
            return format!("{}://***:***@{}", &raw[..scheme_end], &rest[at_pos + 1..]);
        }
    }
    raw.to_string()
}

fn percent_decode(input: &str) -> Result<String, ProxyError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if bytes.len() - i < 3 {
                return Err(ProxyError::InvalidUrl(
                    "incomplete percent-encoding in credentials".into(),
                ));
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ProxyError::InvalidUrl("non-UTF-8 percent-encoded credentials".into()))
}

fn hex_val(b: u8) -> Result<u8, ProxyError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProxyError::InvalidUrl(
            "invalid hex digit in percent-encoded credentials".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_valid_urls_including_ipv6_and_special_creds() {
        let p = parse_proxy_url("socks5://127.0.0.1:10808").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 10808);
        assert!(p.credentials.is_none());

        let p2 = parse_proxy_url("socks5h://u%40name:p%3A%2Fss@[::1]:1080").unwrap();
        assert_eq!(p2.kind, ProxyKind::Socks5);
        assert_eq!(p2.host, "::1");
        assert_eq!(p2.port, 1080);
        let c = p2.credentials.unwrap();
        assert_eq!(c.username, "u@name");
        assert_eq!(c.password, "p:/ss");

        let p3 = parse_proxy_url("http://alice:secret@proxy.example.com:8080").unwrap();
        assert_eq!(p3.kind, ProxyKind::Http);
        assert_eq!(p3.host, "proxy.example.com");
        assert_eq!(p3.port, 8080);
        assert_eq!(p3.credentials.unwrap().password, "secret");
    }

    #[test]
    fn rejects_invalid_urls() {
        assert!(parse_proxy_url("").is_err());
        assert!(parse_proxy_url("   \r\n  ").is_err());
        assert!(parse_proxy_url("https://127.0.0.1:8080").is_err());
        assert!(parse_proxy_url("socks5://127.0.0.1").is_err());
        assert!(parse_proxy_url("socks5://127.0.0.1:0").is_err());
        assert!(parse_proxy_url("socks5://[]:1080").is_err());
        assert!(parse_proxy_url("http://127.0.0.1:8080/extra").is_err());
        assert!(parse_proxy_url("socks5://user%2:pass@127.0.0.1:1080").is_err());
        assert!(parse_proxy_url("socks5://user%ZZ:pass@127.0.0.1:1080").is_err());
        assert!(parse_proxy_url("socks5://%FF:pass@127.0.0.1:1080").is_err());
    }

    #[test]
    fn redacts_credentials_from_urls() {
        let r = redact_url("socks5://alice:supersecret@127.0.0.1:10808");
        assert!(!r.contains("supersecret"));
        assert!(!r.contains("alice"));
        assert!(r.contains("127.0.0.1:10808"));

        let r2 = redact_url("socks5://bad:pass@not a url");
        assert!(!r2.contains("pass"));
    }

    proptest! {
        #[test]
        fn parse_proxy_url_never_panics(s in ".*") {
            let _ = parse_proxy_url(&s);
            let _ = redact_url(&s);
        }

        #[test]
        fn parse_proxy_url_arbitrary_bytes_lossy_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let lossy = String::from_utf8_lossy(&bytes);
            let _ = parse_proxy_url(&lossy);
            let _ = redact_url(&lossy);
        }

        #[test]
        fn structured_proxy_urls_roundtrip_and_redact(
            scheme in prop_oneof![Just("socks5"), Just("socks5h"), Just("http"), Just("SOCKS5"), Just("HTTP")],
            host in prop_oneof![
                (1u8..=254, 0u8..=255, 0u8..=255, 1u8..=254).prop_map(|(a,b,c,d)| format!("{a}.{b}.{c}.{d}")),
                Just("[::1]".to_string()),
                "[a-z]{3,10}\\.(com|net|org)".prop_map(|h| h),
            ],
            port in 1u16..=65535,
            creds in proptest::option::of(("[a-zA-Z0-9._-]{1,16}", "[a-zA-Z0-9._-]{1,16}")),
            trailing_slash in any::<bool>(),
        ) {
            let auth = creds.as_ref().map(|(u, p)| format!("{u}:{p}@")).unwrap_or_default();
            let slash = if trailing_slash { "/" } else { "" };
            let url = format!("{scheme}://{auth}{host}:{port}{slash}");

            let parsed = parse_proxy_url(&url).expect("structured proxy URL should parse");
            let expected_kind = if scheme.eq_ignore_ascii_case("http") {
                ProxyKind::Http
            } else {
                ProxyKind::Socks5
            };
            prop_assert_eq!(parsed.kind, expected_kind);
            prop_assert_eq!(parsed.port, port);
            prop_assert_eq!(parsed.host.as_str(), host.trim_matches(['[', ']']));

            let redacted = redact_url(&url);
            if let Some((u, p)) = creds {
                let pc = parsed.credentials.as_ref().unwrap();
                prop_assert_eq!(&pc.username, &u);
                prop_assert_eq!(&pc.password, &p);

                let rp = parse_proxy_url(&redacted).expect("redacted URL should parse");
                let rcreds = rp.credentials.expect("redacted URL should keep credential markers");
                prop_assert_eq!(rcreds.username, "***");
                prop_assert_eq!(rcreds.password, "***");
            } else {
                prop_assert!(parsed.credentials.is_none());
            }
        }
    }
}
