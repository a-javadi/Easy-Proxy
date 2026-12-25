//! Proxy health check via HTTP request through the configured proxy (Section 9.5).

use std::time::{Duration, Instant};

use chrono::Utc;
use pb_core::{ProxyHealth, ProxyHealthState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use url::Url;

use crate::{connect_via_proxy_chain, ProxyEndpoint, ProxyTarget};

const SLOW_THRESHOLD_MS: u64 = 1500;

/// Tests `endpoint` by connecting through it to `test_url` (e.g. `http://cp.cloudflare.com/generate_204`).
pub async fn test_proxy(
    endpoint: &ProxyEndpoint,
    test_url: &str,
    total_timeout: Duration,
) -> ProxyHealth {
    test_proxy_chain(std::slice::from_ref(endpoint), test_url, total_timeout).await
}

/// Tests an ordered proxy chain (`[first_dialed_from_pc, ..., entry_proxy]`) end-to-end against `test_url`.
pub async fn test_proxy_chain(
    chain: &[ProxyEndpoint],
    test_url: &str,
    total_timeout: Duration,
) -> ProxyHealth {
    let checked_at = Utc::now();
    let parsed = match Url::parse(test_url) {
        Ok(u) => u,
        Err(err) => {
            return ProxyHealth {
                state: ProxyHealthState::Down,
                ok: false,
                latency_ms: None,
                error: Some(format!("invalid test_url: {err}")),
                checked_at,
            };
        }
    };

    if parsed.scheme() != "http" {
        return ProxyHealth {
            state: ProxyHealthState::Down,
            ok: false,
            latency_ms: None,
            error: Some(format!(
                "test_url must use http:// scheme for lightweight health checks (got `{}`)",
                parsed.scheme()
            )),
            checked_at,
        };
    }

    let Some(host_raw) = parsed.host_str() else {
        return ProxyHealth {
            state: ProxyHealthState::Down,
            ok: false,
            latency_ms: None,
            error: Some("test_url missing host".into()),
            checked_at,
        };
    };
    let host = host_raw.trim_matches(['[', ']']).to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };

    let target = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ProxyTarget::Ip(std::net::SocketAddr::new(ip, port))
    } else {
        ProxyTarget::Domain(host.clone(), port)
    };

    let start = Instant::now();
    let run = async {
        let mut stream =
            connect_via_proxy_chain(chain, &target, total_timeout, total_timeout).await?;
        let host_hdr = if port == 80 {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else {
            target.to_authority()
        };
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Easy-Proxy-HealthCheck/1.0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;

        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(crate::ProxyError::HttpProtocol(
                "empty response from test_url".into(),
            ));
        }
        let first_line = std::str::from_utf8(&buf[..n])
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        let status: u16 = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                crate::ProxyError::HttpProtocol(format!("malformed status line: `{first_line}`"))
            })?;
        if (200..400).contains(&status) {
            Ok(())
        } else {
            Err(crate::ProxyError::HttpConnectRejected {
                status,
                reason: first_line.to_string(),
            })
        }
    };

    match timeout(total_timeout, run).await {
        Ok(Ok(())) => {
            let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let state = if latency_ms >= SLOW_THRESHOLD_MS {
                ProxyHealthState::Slow
            } else {
                ProxyHealthState::Ok
            };
            ProxyHealth {
                state,
                ok: true,
                latency_ms: Some(latency_ms),
                error: None,
                checked_at: Utc::now(),
            }
        }
        Ok(Err(err)) => ProxyHealth {
            state: ProxyHealthState::Down,
            ok: false,
            latency_ms: None,
            error: Some(err.to_string()),
            checked_at: Utc::now(),
        },
        Err(_) => ProxyHealth {
            state: ProxyHealthState::Down,
            ok: false,
            latency_ms: None,
            error: Some(format!("health check timed out after {total_timeout:?}")),
            checked_at: Utc::now(),
        },
    }
}
