#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_relay::sniff::{inspect_buffer, parse_http_host, parse_tls_sni, ParseStatus};

fn check_domain_invariant(status: &ParseStatus) {
    if let ParseStatus::Found(domain) = status {
        assert!(!domain.is_empty());
        assert!(domain.len() <= 253);
        assert!(domain.contains('.'));
        assert_eq!(domain, &domain.to_ascii_lowercase());
    }
}

fuzz_target!(|data: &[u8]| {
    let s1 = inspect_buffer(data);
    let s2 = parse_tls_sni(data);
    let s3 = parse_http_host(data);

    check_domain_invariant(&s1);
    check_domain_invariant(&s2);
    check_domain_invariant(&s3);
});
