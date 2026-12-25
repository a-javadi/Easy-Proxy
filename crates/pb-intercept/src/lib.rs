//! Interception layer: `MockInterceptor` for cross-platform testing, pure-Rust IPv4/IPv6
//! packet reflection & RST synthesis helpers, bounded pending-SYN queue, and Windows WinDivert backend.

pub mod forward_policy;
pub mod mock;
pub mod packet;
pub mod pending;
#[cfg(windows)]
pub mod windows;

pub use forward_policy::{
    build_forward_filter, classify_hotspot_udp, hotspot_client_subnet, hotspot_gateway_ip,
    is_bypassed_destination, is_hotspot_client_ip, rewrite_forward_client_to_relay,
    rewrite_forward_relay_to_client, ForwardClientKey, ForwardFlowEntry, ForwardFlowInsert,
    ForwardFlowTable, ForwardRelayKey, ForwardUdpAction, DEFAULT_HOTSPOT_SUBNET,
};

pub use mock::{MockConnOutcome, MockInterceptor};
pub use packet::{build_udp_response_packet, extract_udp_payload};
pub use pending::{PendingSyn, PendingSynQueue, SocketPidKey};
#[cfg(windows)]
pub use windows::{DnsPacketHandler, WinDivertConfig, WinDivertInterceptor};
