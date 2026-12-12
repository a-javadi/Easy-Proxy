//! Pure-Rust IPv4/TCP packet parsing, streamdump-style address reflection,
//! RFC 1071 checksum computation, and TCP RST synthesis.
//!
//! All functions in this module are OS-independent, allocation-free, and safe.

use std::net::Ipv4Addr;

pub const IPPROTO_TCP: u8 = 6;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Parsed metadata of an IPv4 TCP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4TcpMeta {
    pub ihl_bytes: usize,
    pub total_len: usize,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
}

impl Ipv4TcpMeta {
    #[inline]
    pub fn is_syn_only(&self) -> bool {
        (self.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN
    }

    #[inline]
    pub fn is_fin(&self) -> bool {
        (self.flags & TCP_FLAG_FIN) != 0
    }

    #[inline]
    pub fn is_rst(&self) -> bool {
        (self.flags & TCP_FLAG_RST) != 0
    }
}

/// Parses an IPv4 TCP packet header without allocating.
/// Returns `None` if the buffer is not a valid IPv4 TCP packet (including non-initial fragments).
pub fn parse_ipv4_tcp(pkt: &[u8]) -> Option<Ipv4TcpMeta> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl_bytes = usize::from(pkt[0] & 0x0F) * 4;
    if ihl_bytes < 20 || pkt.len() < ihl_bytes + 20 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl_bytes + 20 || total_len > pkt.len() {
        return None;
    }
    // Reject non-zero fragment offset (cannot read TCP header).
    let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
    if frag_off != 0 {
        return None;
    }
    if pkt[9] != IPPROTO_TCP {
        return None;
    }

    let tcp = &pkt[ihl_bytes..total_len];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() < tcp_hdr_len {
        return None;
    }

    Some(Ipv4TcpMeta {
        ihl_bytes,
        total_len,
        src_ip: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst_ip: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

/// Reflects an outbound app packet `(C_ip:C_port -> D_ip:D_port)` into an inbound packet
/// targeting the local relay `(D_ip:C_port -> C_ip:relay_port)`.
///
/// Caller must mark `WINDIVERT_ADDRESS.Outbound = 0` and recalculate checksums before injection.
pub fn rewrite_client_to_relay(pkt: &mut [u8], ihl_bytes: usize, relay_port: u16) -> Option<()> {
    if pkt.len() < ihl_bytes + 20 || ihl_bytes < 20 {
        return None;
    }
    let mut c_ip = [0u8; 4];
    let mut d_ip = [0u8; 4];
    c_ip.copy_from_slice(&pkt[12..16]);
    d_ip.copy_from_slice(&pkt[16..20]);

    // src = D_ip, dst = C_ip
    pkt[12..16].copy_from_slice(&d_ip);
    pkt[16..20].copy_from_slice(&c_ip);

    // tcp.dst_port = relay_port (src_port remains C_port)
    pkt[ihl_bytes + 2..ihl_bytes + 4].copy_from_slice(&relay_port.to_be_bytes());
    Some(())
}

/// Reflects an outbound relay packet `(C_ip:relay_port -> D_ip:C_port)` into an inbound packet
/// returning to the app `(D_ip:orig_dst_port -> C_ip:C_port)`.
///
/// Caller must mark `WINDIVERT_ADDRESS.Outbound = 0` and recalculate checksums before injection.
pub fn rewrite_relay_to_client(pkt: &mut [u8], ihl_bytes: usize, orig_dst_port: u16) -> Option<()> {
    if pkt.len() < ihl_bytes + 20 || ihl_bytes < 20 {
        return None;
    }
    let mut c_ip = [0u8; 4];
    let mut d_ip = [0u8; 4];
    c_ip.copy_from_slice(&pkt[12..16]);
    d_ip.copy_from_slice(&pkt[16..20]);

    // src = D_ip, dst = C_ip
    pkt[12..16].copy_from_slice(&d_ip);
    pkt[16..20].copy_from_slice(&c_ip);

    // tcp.src_port = orig_dst_port (dst_port remains C_port)
    pkt[ihl_bytes..ihl_bytes + 2].copy_from_slice(&orig_dst_port.to_be_bytes());
    Some(())
}

/// Synthesizes a 40-byte inbound IPv4 TCP `RST|ACK` packet from an outbound TCP `SYN` packet
/// so blocked connections fail immediately ("connection refused") instead of waiting ~20s for SYN retries.
pub fn build_rst_from_syn(syn_pkt: &[u8]) -> Option<[u8; 40]> {
    let meta = parse_ipv4_tcp(syn_pkt)?;
    let mut rst = [0u8; 40];

    // IPv4 header (20 bytes)
    rst[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    rst[1] = 0x00; // DSCP/ECN
    rst[2..4].copy_from_slice(&40u16.to_be_bytes());
    rst[4..6].copy_from_slice(&0u16.to_be_bytes()); // Identification
    rst[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    rst[8] = 64; // TTL
    rst[9] = IPPROTO_TCP;
    // Checksum at 10..12 filled below
    rst[12..16].copy_from_slice(&meta.dst_ip.octets()); // src = D_ip
    rst[16..20].copy_from_slice(&meta.src_ip.octets()); // dst = C_ip

    // TCP header (20 bytes)
    rst[20..22].copy_from_slice(&meta.dst_port.to_be_bytes()); // src_port = D_port
    rst[22..24].copy_from_slice(&meta.src_port.to_be_bytes()); // dst_port = C_port
    rst[24..28].copy_from_slice(&0u32.to_be_bytes()); // seq = 0
    rst[28..32].copy_from_slice(&meta.seq.wrapping_add(1).to_be_bytes()); // ack = syn.seq + 1
    rst[32] = 0x50; // Data offset = 5 (20 bytes)
    rst[33] = TCP_FLAG_RST | TCP_FLAG_ACK;
    rst[34..36].copy_from_slice(&0u16.to_be_bytes()); // window = 0
                                                      // Checksum at 36..38 filled below
    rst[38..40].copy_from_slice(&0u16.to_be_bytes()); // urgent ptr = 0

    recalc_ipv4_tcp_checksums(&mut rst)?;
    Some(rst)
}

/// Computes and writes both the IPv4 header checksum and TCP checksum in place.
pub fn recalc_ipv4_tcp_checksums(pkt: &mut [u8]) -> Option<()> {
    let meta = parse_ipv4_tcp(pkt)?;
    let ihl = meta.ihl_bytes;
    let total = meta.total_len;

    // 1. IPv4 header checksum
    pkt[10] = 0;
    pkt[11] = 0;
    let ip_csum = ones_complement_checksum(&pkt[..ihl], 0);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // 2. TCP checksum (IPv4 pseudo-header + TCP segment)
    pkt[ihl + 16] = 0;
    pkt[ihl + 17] = 0;

    let tcp_len = u16::try_from(total - ihl).ok()?;
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&pkt[12..16]);
    pseudo[4..8].copy_from_slice(&pkt[16..20]);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_TCP;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());

    let pseudo_sum = sum_16bit_words(&pseudo);
    let tcp_csum = ones_complement_checksum(&pkt[ihl..total], pseudo_sum);
    pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());

    Some(())
}

/// Returns `true` if `ip` is loopback, link-local, multicast, broadcast, unspecified,
/// or private RFC 1918 LAN (should never be redirected in M0).
pub fn is_bypass_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        // Carrier-grade NAT 100.64.0.0/10
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64)
}

fn sum_16bit_words(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u32::from(u16::from_be_bytes([hi, lo]));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

fn ones_complement_checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial + sum_16bit_words(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_syn(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
    ) -> [u8; 40] {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 128;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = TCP_FLAG_SYN;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        recalc_ipv4_tcp_checksums(&mut pkt).unwrap();
        pkt
    }

    #[test]
    fn parse_and_reflect_roundtrip() {
        let c_ip = Ipv4Addr::new(192, 168, 1, 50);
        let d_ip = Ipv4Addr::new(93, 184, 216, 34);
        let mut pkt = make_syn(c_ip, 51234, d_ip, 443, 0x11223344);

        let meta = parse_ipv4_tcp(&pkt).unwrap();
        assert_eq!(meta.src_ip, c_ip);
        assert_eq!(meta.dst_ip, d_ip);
        assert_eq!(meta.src_port, 51234);
        assert_eq!(meta.dst_port, 443);
        assert!(meta.is_syn_only());

        // Client -> Relay reflection
        rewrite_client_to_relay(&mut pkt, meta.ihl_bytes, 49000).unwrap();
        let m2 = parse_ipv4_tcp(&pkt).unwrap();
        assert_eq!(m2.src_ip, d_ip);
        assert_eq!(m2.src_port, 51234);
        assert_eq!(m2.dst_ip, c_ip);
        assert_eq!(m2.dst_port, 49000);

        // Relay -> Client reflection (simulated reply from C_ip:49000 -> D_ip:51234)
        let mut reply = make_syn(c_ip, 49000, d_ip, 51234, 0x55667788);
        rewrite_relay_to_client(&mut reply, 20, 443).unwrap();
        let m3 = parse_ipv4_tcp(&reply).unwrap();
        assert_eq!(m3.src_ip, d_ip);
        assert_eq!(m3.src_port, 443);
        assert_eq!(m3.dst_ip, c_ip);
        assert_eq!(m3.dst_port, 51234);
    }

    #[test]
    fn build_rst_from_syn_has_valid_headers_and_checksums() {
        let c_ip = Ipv4Addr::new(10, 0, 0, 5);
        let d_ip = Ipv4Addr::new(1, 1, 1, 1);
        let syn = make_syn(c_ip, 60000, d_ip, 443, u32::MAX);

        let rst = build_rst_from_syn(&syn).unwrap();
        let meta = parse_ipv4_tcp(&rst).unwrap();
        assert_eq!(meta.src_ip, d_ip);
        assert_eq!(meta.dst_ip, c_ip);
        assert_eq!(meta.src_port, 443);
        assert_eq!(meta.dst_port, 60000);
        assert_eq!(meta.seq, 0);
        assert_eq!(meta.ack, 0); // wraps u32::MAX + 1 -> 0
        assert_eq!(meta.flags, TCP_FLAG_RST | TCP_FLAG_ACK);

        // Verify IPv4 header checksum validates to 0
        assert_eq!(ones_complement_checksum(&rst[..20], 0), 0);

        // Verify TCP checksum validates to 0
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&rst[12..16]);
        pseudo[4..8].copy_from_slice(&rst[16..20]);
        pseudo[9] = IPPROTO_TCP;
        pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(
            ones_complement_checksum(&rst[20..40], sum_16bit_words(&pseudo)),
            0
        );
    }

    #[test]
    fn parse_rejects_truncated_and_non_tcp() {
        assert!(parse_ipv4_tcp(&[0u8; 10]).is_none());
        let mut pkt = make_syn(Ipv4Addr::LOCALHOST, 1, Ipv4Addr::LOCALHOST, 2, 0);
        pkt[9] = 17; // UDP
        assert!(parse_ipv4_tcp(&pkt).is_none());
    }
}
