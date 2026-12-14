#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_proxy::http_connect::{parse_connect_response, parse_connect_status_line, HttpConnectParse};
use pb_proxy::socks5::{parse_connect_reply, parse_method_reply, parse_userpass_reply};

fuzz_target!(|data: &[u8]| {
    let _ = parse_method_reply(data, false);
    let _ = parse_method_reply(data, true);
    let _ = parse_userpass_reply(data);

    if let Ok(Some(consumed)) = parse_connect_reply(data) {
        assert!(consumed <= data.len());
        assert!(consumed >= 7);
    }

    let _ = parse_connect_status_line(data);
    if let Ok(HttpConnectParse::Complete {
        status, leftover, ..
    }) = parse_connect_response(data)
    {
        assert!((100..=999).contains(&status));
        assert!(leftover.len() <= data.len());
    }
});
