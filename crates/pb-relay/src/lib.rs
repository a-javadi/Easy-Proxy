//! Async TCP relay, read-only domain sniffer (TLS SNI / HTTP Host), and Engine API.

pub mod dns;
pub mod engine;
pub mod relay;
pub mod sniff;

pub use dns::{
    build_a_query, build_error_response, extract_first_answer_ip, get_rcode, resolve_dns_query,
    test_dns_server, DnsQueryError, RCODE_REFUSED, RCODE_SERVFAIL,
};
pub use engine::{CredentialStore, Engine, InMemoryCredentials};
pub use relay::{RelayConfig, RelayServer, RelayStats};
pub use sniff::{parse_http_host, parse_tls_sni, sniff_domain, SniffResult};
