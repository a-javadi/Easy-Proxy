//! Cross-platform interceptor and decision engine contracts (Section 8.1).

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use uuid::Uuid;

use crate::events::EventSink;
use crate::flow::FlowTable;

/// Metadata for a newly observed outbound connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewConn {
    pub pid: u32,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Decision returned by the rule engine on the interceptor hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Direct,
    Block,
    Proxy {
        proxy_id: Uuid,
        app_id: Option<Uuid>,
    },
    Adapter {
        adapter_id: String,
        app_id: Option<Uuid>,
    },
}

/// Fast, synchronous, lock-free decision callback invoked by the interceptor.
pub trait Decider: Send + Sync {
    fn decide(&self, conn: &NewConn) -> Decision;
}

/// Runtime context handed to an `Interceptor` when starting.
pub struct InterceptCtx {
    pub relay_port_v4: u16,
    pub relay_port_v6: Option<u16>,
    pub decider: Arc<dyn Decider>,
    pub flows: Arc<FlowTable>,
    pub events: EventSink,
}

/// Active interception handle. Dropping or calling `stop` must be idempotent
/// and immediately restore normal networking.
pub trait InterceptHandle: Send {
    fn stop(self: Box<Self>);
}

/// Per-OS traffic interception backend (WinDivert on Windows, MockInterceptor in tests).
pub trait Interceptor: Send + Sync {
    fn start(&self, ctx: InterceptCtx) -> Result<Box<dyn InterceptHandle>>;
}
