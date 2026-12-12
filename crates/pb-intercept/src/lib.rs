//! Interception layer: `MockInterceptor` for cross-platform testing, pure-Rust IPv4/IPv6
//! packet reflection & RST synthesis helpers, and bounded pending-SYN queue.

pub mod mock;
pub mod packet;
pub mod pending;

pub use mock::{MockConnOutcome, MockInterceptor};
pub use pending::{PendingSyn, PendingSynQueue, SocketPidKey};
