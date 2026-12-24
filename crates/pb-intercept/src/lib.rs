//! Interception layer: `MockInterceptor` for cross-platform testing, pure-Rust IPv4/IPv6
//! packet reflection & RST synthesis helpers, bounded pending-SYN queue, and Windows WinDivert backend.

pub mod mock;
pub mod packet;
pub mod pending;
#[cfg(windows)]
pub mod windows;

pub use mock::{MockConnOutcome, MockInterceptor};
pub use packet::{build_udp_response_packet, extract_udp_payload};
pub use pending::{PendingSyn, PendingSynQueue, SocketPidKey};
#[cfg(windows)]
pub use windows::{DnsPacketHandler, WinDivertConfig, WinDivertInterceptor};
