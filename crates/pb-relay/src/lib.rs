//! Async TCP relay, read-only domain sniffer (TLS SNI / HTTP Host), and Engine API.

pub mod engine;
pub mod relay;
pub mod sniff;

pub use engine::{CredentialStore, Engine, InMemoryCredentials};
pub use relay::{RelayConfig, RelayServer, RelayStats};
pub use sniff::{parse_http_host, parse_tls_sni, sniff_domain, SniffResult};
