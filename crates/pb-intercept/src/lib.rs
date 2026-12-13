//! Interception layer: `MockInterceptor` for cross-platform testing, pure-Rust IPv4/IPv6
//! packet reflection & RST synthesis helpers, bounded pending-SYN queue, and Windows WinDivert backend.

pub mod mock;
pub mod packet;
pub mod pending;
#[cfg(windows)]
pub mod windows;

pub use mock::{MockConnOutcome, MockInterceptor};
pub use pending::{PendingSyn, PendingSynQueue, SocketPidKey};
#[cfg(windows)]
pub use windows::{WinDivertConfig, WinDivertInterceptor};
