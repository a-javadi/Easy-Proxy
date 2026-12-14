#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_intercept::packet::{
    build_rst_from_syn, packet_wire_len, parse_ip_tcp, parse_ip_udp, recalc_checksums,
    rewrite_client_to_relay, rewrite_relay_to_client, verify_checksums, TCP_FLAG_ACK, TCP_FLAG_RST,
};

fuzz_target!(|data: &[u8]| {
    if let Some(len) = packet_wire_len(data) {
        assert!(len <= data.len());
    }

    let _ = parse_ip_udp(data);

    if let Some(meta) = parse_ip_tcp(data) {
        assert!(meta.total_len <= data.len());
        assert!(meta.total_len >= meta.ip_hdr_len + 20);

        if let Some(rst) = build_rst_from_syn(data) {
            let rst_meta = parse_ip_tcp(&rst).expect("synthesized RST must parse cleanly");
            assert!(verify_checksums(&rst));
            assert_eq!(rst_meta.src_ip, meta.dst_ip);
            assert_eq!(rst_meta.dst_ip, meta.src_ip);
            assert_eq!(rst_meta.src_port, meta.dst_port);
            assert_eq!(rst_meta.dst_port, meta.src_port);
            assert_eq!(rst_meta.ack, meta.seq.wrapping_add(1));
            assert_eq!(rst_meta.flags, TCP_FLAG_RST | TCP_FLAG_ACK);
        }

        let mut buf = data.to_vec();
        if rewrite_client_to_relay(&mut buf, &meta, 40000).is_some() {
            let rewritten = parse_ip_tcp(&buf).expect("rewritten client->relay packet must parse");
            assert_eq!(rewritten.dst_port, 40000);
            assert!(recalc_checksums(&mut buf).is_some());
            assert!(verify_checksums(&buf));
        }

        let mut buf2 = data.to_vec();
        if rewrite_relay_to_client(&mut buf2, &meta, 443).is_some() {
            let rewritten = parse_ip_tcp(&buf2).expect("rewritten relay->client packet must parse");
            assert_eq!(rewritten.src_port, 443);
            assert!(recalc_checksums(&mut buf2).is_some());
            assert!(verify_checksums(&buf2));
        }
    }
});
