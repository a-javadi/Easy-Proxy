//! Versioned line-delimited JSON-RPC protocol over the privileged Named Pipe (Section 11 & 13.2).
//!
//! Pure cross-platform Rust with bounded frame encoding/decoding and secret redaction in `Debug`.

use std::collections::HashMap;
use std::fmt;

use pb_core::{
    AppChildGroup, Config, DnsHealth, EngineStatus, Event, HotspotConfig, HotspotStatus, Proxy,
    ProxyHealth,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use uuid::Uuid;

use crate::updater::{UpdateInfo, UpdateInstallResult};

/// Wire protocol version spoken by `pb-service` and desktop clients.
pub const PROTOCOL_VERSION: u32 = 2;

/// Maximum serialized line-delimited frame size (4 MiB).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Errors returned by frame encoding/decoding.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame size {len} bytes exceeds maximum allowed {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("empty RPC frame")]
    EmptyFrame,
    #[error("invalid JSON RPC frame: {0}")]
    Json(#[from] serde_json::Error),
}

/// Errors returned when reading a bounded line frame from an async reader.
#[derive(Debug, Error)]
pub enum FrameReadError {
    #[error("I/O error reading RPC frame: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

/// Execution mode reported by the privileged service in [`ServiceInfo`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMode {
    Service,
    Helper,
    Standalone,
}

/// Handshake metadata returned by [`RpcMethod::Hello`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceInfo {
    pub protocol_version: u32,
    pub service_pid: u32,
    pub elevated: bool,
    pub service_mode: ServiceMode,
}

/// Structured error returned for a failed RPC call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

/// Request envelope sent from a pipe client to the service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcRequest {
    pub id: u64,
    pub method: RpcMethod,
}

/// RPC operations mirroring the narrow `Engine` API (Section 11 & 13.2).
///
/// Custom [`fmt::Debug`] redacts all credential maps and draft passwords so secrets
/// are never emitted to logs.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", content = "params", rename_all = "snake_case")]
pub enum RpcMethod {
    Hello {
        client_version: u32,
    },
    ApplyConfig {
        config: Config,
        credentials: HashMap<String, String>,
    },
    StartEngine {
        config: Config,
        credentials: HashMap<String, String>,
    },
    StopEngine,
    GetStatus,
    TestProxy {
        config: Config,
        credentials: HashMap<String, String>,
        id: Uuid,
    },
    TestAllProxies {
        config: Config,
        credentials: HashMap<String, String>,
    },
    TestProxyDraft {
        proxy: Proxy,
        password: Option<String>,
        test_url: String,
    },
    TestDnsServer {
        config: Config,
        credentials: HashMap<String, String>,
        id: Uuid,
    },
    GetHotspotStatus,
    StartHotspot {
        config: Box<HotspotConfig>,
        passphrase: Option<String>,
    },
    StopHotspot,
    GetChildrenTree {
        config: Config,
    },
    EnsureFirewallRule {
        exe_paths: Vec<String>,
    },
    CheckForUpdate {
        current_version: String,
    },
    InstallUpdate {
        current_version: String,
        expected_version: Option<String>,
    },
    Shutdown,
}

impl fmt::Debug for RpcMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { client_version } => f
                .debug_struct("Hello")
                .field("client_version", client_version)
                .finish(),
            Self::ApplyConfig {
                config,
                credentials,
            } => f
                .debug_struct("ApplyConfig")
                .field("proxies", &config.proxies.len())
                .field("apps", &config.apps.len())
                .field("credentials_count", &credentials.len())
                .field("credentials", &"<redacted>")
                .finish(),
            Self::StartEngine {
                config,
                credentials,
            } => f
                .debug_struct("StartEngine")
                .field("proxies", &config.proxies.len())
                .field("apps", &config.apps.len())
                .field("credentials_count", &credentials.len())
                .field("credentials", &"<redacted>")
                .finish(),
            Self::StopEngine => f.write_str("StopEngine"),
            Self::GetStatus => f.write_str("GetStatus"),
            Self::TestProxy {
                config,
                credentials,
                id,
            } => f
                .debug_struct("TestProxy")
                .field("id", id)
                .field("proxies", &config.proxies.len())
                .field("credentials_count", &credentials.len())
                .field("credentials", &"<redacted>")
                .finish(),
            Self::TestAllProxies {
                config,
                credentials,
            } => f
                .debug_struct("TestAllProxies")
                .field("proxies", &config.proxies.len())
                .field("credentials_count", &credentials.len())
                .field("credentials", &"<redacted>")
                .finish(),
            Self::TestProxyDraft {
                proxy,
                password,
                test_url,
            } => f
                .debug_struct("TestProxyDraft")
                .field("proxy_id", &proxy.id)
                .field("kind", &proxy.kind)
                .field("host", &proxy.host)
                .field("port", &proxy.port)
                .field("has_password", &password.is_some())
                .field("password", &"<redacted>")
                .field("test_url", test_url)
                .finish(),
            Self::TestDnsServer {
                config,
                credentials,
                id,
            } => f
                .debug_struct("TestDnsServer")
                .field("dns_id", id)
                .field("dns_servers", &config.dns_servers.len())
                .field("credentials_count", &credentials.len())
                .field("credentials", &"<redacted>")
                .finish(),
            Self::GetHotspotStatus => f.write_str("GetHotspotStatus"),
            Self::StartHotspot { config, passphrase } => f
                .debug_struct("StartHotspot")
                .field("source_adapter_id", &config.source_adapter_id)
                .field("ssid", &config.ssid)
                .field("band", &config.band)
                .field("has_passphrase", &passphrase.is_some())
                .field("passphrase", &"<redacted>")
                .finish(),
            Self::StopHotspot => f.write_str("StopHotspot"),
            Self::GetChildrenTree { config } => f
                .debug_struct("GetChildrenTree")
                .field("apps", &config.apps.len())
                .finish(),
            Self::EnsureFirewallRule { exe_paths } => f
                .debug_struct("EnsureFirewallRule")
                .field("exe_paths", exe_paths)
                .finish(),
            Self::CheckForUpdate { current_version } => f
                .debug_struct("CheckForUpdate")
                .field("current_version", current_version)
                .finish(),
            Self::InstallUpdate {
                current_version,
                expected_version,
            } => f
                .debug_struct("InstallUpdate")
                .field("current_version", current_version)
                .field("expected_version", expected_version)
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// Successful return payload for an RPC request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RpcValue {
    Ok,
    Hello(ServiceInfo),
    Status(EngineStatus),
    ProxyHealth(ProxyHealth),
    ProxyHealthMap(HashMap<Uuid, ProxyHealth>),
    DnsHealth(DnsHealth),
    HotspotStatus(HotspotStatus),
    ChildrenTree(Vec<AppChildGroup>),
    UpdateInfo(UpdateInfo),
    UpdateInstall(UpdateInstallResult),
}

/// Response envelope paired with an [`RpcRequest`] by `id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RpcResponse {
    pub id: u64,
    pub result: Result<RpcValue, RpcError>,
}

/// Line-delimited JSON frame carried over the Named Pipe.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "frame", content = "data", rename_all = "snake_case")]
pub enum RpcFrame {
    Request(RpcRequest),
    Response(RpcResponse),
    Event(Event),
}

/// Encodes an [`RpcFrame`] as single-line UTF-8 JSON terminated by `\n`, bounded by [`MAX_FRAME_BYTES`].
pub fn encode_frame(frame: &RpcFrame) -> Result<Vec<u8>, ProtocolError> {
    let mut bytes = serde_json::to_vec(frame)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: bytes.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(bytes)
}

/// Decodes a single line-delimited [`RpcFrame`] from raw bytes, strictly bounded by [`MAX_FRAME_BYTES`].
///
/// Never panics on arbitrary byte sequences.
pub fn decode_frame(raw: &[u8]) -> Result<RpcFrame, ProtocolError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: raw.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let trimmed = trim_ascii_whitespace(raw);
    if trimmed.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    let frame = serde_json::from_slice(trimmed)?;
    Ok(frame)
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Reads and decodes one `\n`-terminated frame without ever buffering more than [`MAX_FRAME_BYTES`].
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub async fn read_bounded_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<RpcFrame>, FrameReadError> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let frame = decode_frame(&buf)?;
            return Ok(Some(frame));
        }

        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let line_part_len = nl_pos + 1;
            let total_len = buf.len().saturating_add(line_part_len);
            if total_len > MAX_FRAME_BYTES {
                reader.consume(line_part_len);
                return Err(ProtocolError::FrameTooLarge {
                    len: total_len,
                    max: MAX_FRAME_BYTES,
                }
                .into());
            }
            buf.extend_from_slice(&chunk[..line_part_len]);
            reader.consume(line_part_len);
            let frame = decode_frame(&buf)?;
            return Ok(Some(frame));
        }

        let total_len = buf.len().saturating_add(chunk.len());
        if total_len > MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge {
                len: total_len,
                max: MAX_FRAME_BYTES,
            }
            .into());
        }
        let consumed = chunk.len();
        buf.extend_from_slice(chunk);
        reader.consume(consumed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use pb_core::{
        ChildProcessNode, ConnEvent, ConnState, ProxyHealthState, ProxyKind, StatsSnapshot, Target,
    };
    use tokio::io::BufReader;

    #[test]
    fn roundtrip_all_requests_responses_and_events() {
        let proxy_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let mut creds = HashMap::new();
        creds.insert(
            "proxy:secret-key".to_string(),
            "super-secret-pw".to_string(),
        );

        let proxy = Proxy {
            id: proxy_id,
            name: "Local".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: Some("alice".into()),
            credential_key: Some("proxy:secret-key".into()),
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        };

        let mut cfg = Config::default();
        cfg.proxies.push(proxy.clone());

        let requests = vec![
            RpcMethod::Hello {
                client_version: PROTOCOL_VERSION,
            },
            RpcMethod::ApplyConfig {
                config: cfg.clone(),
                credentials: creds.clone(),
            },
            RpcMethod::StartEngine {
                config: cfg.clone(),
                credentials: creds.clone(),
            },
            RpcMethod::StopEngine,
            RpcMethod::GetStatus,
            RpcMethod::TestProxy {
                config: cfg.clone(),
                credentials: creds.clone(),
                id: proxy_id,
            },
            RpcMethod::TestAllProxies {
                config: cfg.clone(),
                credentials: creds,
            },
            RpcMethod::TestProxyDraft {
                proxy,
                password: Some("draft-secret-pw".into()),
                test_url: "http://cp.cloudflare.com/generate_204".into(),
            },
            RpcMethod::GetChildrenTree { config: cfg },
            RpcMethod::EnsureFirewallRule {
                exe_paths: vec![r"C:\Program Files\Easy-Proxy\easy-proxy-service.exe".into()],
            },
            RpcMethod::CheckForUpdate {
                current_version: "0.1.0".into(),
            },
            RpcMethod::InstallUpdate {
                current_version: "0.1.0".into(),
                expected_version: Some("0.2.0".into()),
            },
            RpcMethod::Shutdown,
        ];

        for (idx, method) in requests.into_iter().enumerate() {
            let debug_text = format!("{method:?}");
            assert!(!debug_text.contains("super-secret-pw"));
            assert!(!debug_text.contains("draft-secret-pw"));
            assert!(!debug_text.contains("proxy:secret-key"));

            let frame = RpcFrame::Request(RpcRequest {
                id: idx as u64 + 1,
                method,
            });
            let encoded = encode_frame(&frame).unwrap();
            assert!(encoded.ends_with(b"\n"));
            assert_eq!(
                encoded.iter().filter(|&&b| b == b'\n').count(),
                1,
                "encoded frame must be strictly single-line"
            );
            let decoded = decode_frame(&encoded).unwrap();
            assert_eq!(decoded, frame);
        }

        let health = ProxyHealth {
            state: ProxyHealthState::Ok,
            ok: true,
            latency_ms: Some(14),
            error: None,
            checked_at: Utc::now(),
        };
        let mut health_map = HashMap::new();
        health_map.insert(proxy_id, health.clone());

        let responses = vec![
            RpcResponse {
                id: 1,
                result: Ok(RpcValue::Ok),
            },
            RpcResponse {
                id: 2,
                result: Ok(RpcValue::Hello(ServiceInfo {
                    protocol_version: PROTOCOL_VERSION,
                    service_pid: 1234,
                    elevated: true,
                    service_mode: ServiceMode::Service,
                })),
            },
            RpcResponse {
                id: 3,
                result: Ok(RpcValue::Status(EngineStatus::Running)),
            },
            RpcResponse {
                id: 4,
                result: Ok(RpcValue::ProxyHealth(health.clone())),
            },
            RpcResponse {
                id: 5,
                result: Ok(RpcValue::ProxyHealthMap(health_map)),
            },
            RpcResponse {
                id: 6,
                result: Ok(RpcValue::ChildrenTree(vec![AppChildGroup {
                    app_id,
                    children: vec![ChildProcessNode {
                        exe_path: r"C:\Windows\System32\cmd.exe".into(),
                        exe_key: r"c:\windows\system32\cmd.exe".into(),
                        display_name: "cmd".into(),
                        parent_exe_path: Some(r"C:\Apps\Ide.exe".into()),
                        depth: 1,
                        active_pids: vec![555],
                        is_running: true,
                        last_seen: Utc::now(),
                        override_rule_id: None,
                        effective_target: Target::Proxy(proxy_id),
                        has_global_rule: false,
                    }],
                }])),
            },
            RpcResponse {
                id: 7,
                result: Ok(RpcValue::UpdateInfo(UpdateInfo {
                    available: true,
                    current_version: "0.1.0".into(),
                    latest_version: Some("0.2.0".into()),
                    notes: Some("Fixes".into()),
                    pub_date: Some("2026-12-16T12:00:00Z".into()),
                    download_url: Some("https://github.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/Easy-Proxy_0.2.0_x64-setup.exe".into()),
                    silent_supported: true,
                })),
            },
            RpcResponse {
                id: 8,
                result: Ok(RpcValue::UpdateInstall(UpdateInstallResult {
                    version: "0.2.0".into(),
                    silent: true,
                    installer_pid: Some(4321),
                })),
            },
            RpcResponse {
                id: 9,
                result: Err(RpcError::new("NOT_ELEVATED", "admin required")),
            },
        ];

        for resp in responses {
            let frame = RpcFrame::Response(resp);
            let encoded = encode_frame(&frame).unwrap();
            let decoded = decode_frame(&encoded).unwrap();
            assert_eq!(decoded, frame);
        }

        let events = vec![
            Event::EngineState(EngineStatus::Starting),
            Event::Connection(ConnEvent {
                id: 42,
                ts: Utc::now(),
                pid: 999,
                app_id: Some(app_id),
                exe: "app.exe".into(),
                dst: "93.184.216.34:443".parse().unwrap(),
                domain: Some("example.com".into()),
                target: Target::Proxy(proxy_id),
                state: ConnState::Opened,
                bytes_up: 10,
                bytes_down: 20,
                error: None,
            }),
            Event::Stats(StatsSnapshot {
                active_flows: 3,
                total_connections: 10,
                total_blocked: 1,
                total_bytes_up: 100,
                total_bytes_down: 200,
            }),
            Event::UpdateProgress(pb_core::UpdateProgress {
                phase: pb_core::UpdatePhase::Downloading,
                version: Some("0.2.0".into()),
                downloaded_bytes: 512 * 1024,
                total_bytes: Some(6 * 1024 * 1024),
            }),
            Event::ProxyHealth {
                id: proxy_id,
                health,
            },
            Event::Warning("loop guard triggered".into()),
        ];

        for ev in events {
            let frame = RpcFrame::Event(ev);
            let encoded = encode_frame(&frame).unwrap();
            let decoded = decode_frame(&encoded).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn decode_frame_bounds_and_arbitrary_bytes_never_panic() {
        assert!(matches!(decode_frame(b""), Err(ProtocolError::EmptyFrame)));
        assert!(matches!(
            decode_frame(b"   \r\n  "),
            Err(ProtocolError::EmptyFrame)
        ));
        assert!(matches!(
            decode_frame(b"\xff\xfe\xfd\x00"),
            Err(ProtocolError::Json(_))
        ));

        let oversized = vec![b' '; MAX_FRAME_BYTES + 1];
        assert!(matches!(
            decode_frame(&oversized),
            Err(ProtocolError::FrameTooLarge { .. })
        ));

        // Encode rejects oversized payloads cleanly too.
        let huge_warning = "x".repeat(MAX_FRAME_BYTES + 16);
        let huge_frame = RpcFrame::Event(Event::Warning(huge_warning));
        assert!(matches!(
            encode_frame(&huge_frame),
            Err(ProtocolError::FrameTooLarge { .. })
        ));

        // Deeply nested JSON hits serde_json's recursion limit instead of blowing the stack.
        let mut deep = vec![b'['; 256];
        deep.extend(vec![b']'; 256]);
        assert!(matches!(decode_frame(&deep), Err(ProtocolError::Json(_))));

        // Two concatenated JSON objects in one line are rejected.
        let req = RpcFrame::Request(RpcRequest {
            id: 1,
            method: RpcMethod::StopEngine,
        });
        let mut two = encode_frame(&req).unwrap();
        two.pop(); // remove '\n'
        two.extend_from_slice(&encode_frame(&req).unwrap());
        assert!(matches!(decode_frame(&two), Err(ProtocolError::Json(_))));

        // Deterministic PRNG byte fuzzing across edge lengths and mutated valid frames.
        let valid = encode_frame(&req).unwrap();
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for i in 0..2000 {
            let len = (next_u64() as usize) % 256;
            let mut buf = Vec::with_capacity(len);
            if i % 2 == 0 && !valid.is_empty() {
                buf.extend_from_slice(&valid[..valid.len().min(len)]);
                if !buf.is_empty() {
                    let pos = (next_u64() as usize) % buf.len();
                    buf[pos] ^= (next_u64() & 0xFF) as u8;
                }
            } else {
                for _ in 0..len {
                    buf.push((next_u64() & 0xFF) as u8);
                }
            }
            let _ = decode_frame(&buf);
        }
    }

    #[tokio::test]
    async fn read_bounded_frame_handles_crlf_eof_and_oversized_stream() {
        let req = RpcFrame::Request(RpcRequest {
            id: 9,
            method: RpcMethod::GetStatus,
        });
        let mut wire = encode_frame(&req).unwrap();
        // Replace '\n' with '\r\n'
        wire.pop();
        wire.extend_from_slice(b"\r\n");
        let resp = RpcFrame::Response(RpcResponse {
            id: 9,
            result: Ok(RpcValue::Status(EngineStatus::Stopped)),
        });
        wire.extend_from_slice(&encode_frame(&resp).unwrap());

        let mut reader = BufReader::with_capacity(7, wire.as_slice());
        assert_eq!(read_bounded_frame(&mut reader).await.unwrap(), Some(req));
        assert_eq!(read_bounded_frame(&mut reader).await.unwrap(), Some(resp));
        assert_eq!(read_bounded_frame(&mut reader).await.unwrap(), None);

        // Oversized stream without newline stops at MAX_FRAME_BYTES.
        let giant = vec![b'a'; MAX_FRAME_BYTES + 64];
        let mut giant_reader = BufReader::with_capacity(4096, giant.as_slice());
        let err = read_bounded_frame(&mut giant_reader).await.unwrap_err();
        assert!(matches!(
            err,
            FrameReadError::Protocol(ProtocolError::FrameTooLarge { .. })
        ));
    }
}
