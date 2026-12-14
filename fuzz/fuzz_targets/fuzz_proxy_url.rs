#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_proxy::{parse_proxy_url, redact_url};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let redacted = redact_url(s);
        if let Ok(parsed) = parse_proxy_url(s) {
            assert!(parsed.port >= 1);
            assert!(!parsed.host.is_empty());
            if parsed.credentials.is_some() {
                let rp =
                    parse_proxy_url(&redacted).expect("redacted valid proxy URL must re-parse");
                let rcreds = rp
                    .credentials
                    .expect("redacted URL must preserve credential slot");
                assert_eq!(rcreds.username, "***");
                assert_eq!(rcreds.password, "***");
            }
            let (proxy, _) = parsed.into_proxy(None);
            assert!(proxy.port >= 1);
        }
    }

    let lossy = String::from_utf8_lossy(data);
    let _ = parse_proxy_url(&lossy);
    let _ = redact_url(&lossy);
});
