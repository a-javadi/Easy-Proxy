//! Engine events and bounded non-blocking event bus.

use std::net::SocketAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::{HotspotStatus, Target};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", content = "message", rename_all = "lowercase")]
pub enum EngineStatus {
    Stopped,
    Starting,
    Running,
    Error(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyHealthState {
    Unknown,
    Ok,
    Slow,
    Down,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyHealth {
    pub state: ProxyHealthState,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
}

impl ProxyHealth {
    pub fn unknown() -> Self {
        Self {
            state: ProxyHealthState::Unknown,
            ok: false,
            latency_ms: None,
            error: None,
            checked_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConnState {
    Opened,
    Updated,
    Closed,
    Failed,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnEvent {
    pub id: u64,
    pub ts: DateTime<Utc>,
    pub pid: u32,
    pub app_id: Option<Uuid>,
    pub exe: String,
    pub dst: SocketAddr,
    pub domain: Option<String>,
    pub target: Target,
    pub state: ConnState,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub active_flows: usize,
    pub total_connections: u64,
    pub total_blocked: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Checking,
    Downloading,
    Verifying,
    Staging,
    LaunchingInstaller,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateProgress {
    pub phase: UpdatePhase,
    pub version: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsHealth {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub resolved_ip: Option<String>,
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum Event {
    EngineState(EngineStatus),
    Connection(ConnEvent),
    Stats(StatsSnapshot),
    ProxyHealth { id: Uuid, health: ProxyHealth },
    DnsHealth { id: Uuid, health: DnsHealth },
    HotspotStatus(HotspotStatus),
    UpdateProgress(UpdateProgress),
    Warning(String),
}

/// Bounded broadcast event sink.
/// Sending is non-blocking and drops events if subscribers lag (never stalls packet threads).
#[derive(Clone)]
pub struct EventSink {
    tx: broadcast::Sender<Event>,
}

impl EventSink {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn emit(&self, event: Event) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }
}

impl Default for EventSink {
    fn default() -> Self {
        Self::new(1024)
    }
}
