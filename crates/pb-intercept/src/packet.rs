//! Pure-Rust IPv4 and IPv6 TCP packet parsing, streamdump-style reflection rewrites,
//! RFC 1071 checksums, and TCP `RST|ACK` packet builders (Section 8.4 & 15.1).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Parsed metadata for an IPv4 or IPv6 TCP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpTcpMeta {
    pub is_ipv6: bool,
    pub ip_hdr_len: usize,
    pub total_len: usize,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
}

impl IpTcpMeta {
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

/// Parsed metadata for an IPv4 or IPv6 UDP packet (used for QUIC/UDP-443 policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpUdpMeta {
    pub is_ipv6: bool,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

/// Returns the wire length in bytes of the IPv4 or IPv6 packet starting at `buf[0]`.
/// Used to split contiguous batches returned by `WinDivertRecvEx`.
pub fn packet_wire_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 6 {
        return None;
    }
    match buf[0] >> 4 {
        4 => {
            let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if len >= 20 && len <= buf.len() {
                Some(len)
            } else {
                None
            }
        }
        6 => {
            let payload = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
            let len = 40usize.checked_add(payload)?;
            if len <= buf.len() {
                Some(len)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parses an IPv4 or IPv6 UDP packet header without heap allocation.
pub fn parse_ip_udp(pkt: &[u8]) -> Option<IpUdpMeta> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 28 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 {
                return None;
            }
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0 || pkt[9] != IPPROTO_UDP {
                return None;
            }
            let udp = &pkt[ihl..];
            Some(IpUdpMeta {
                is_ipv6: false,
                src_ip: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst_ip: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                src_port: u16::from_be_bytes([udp[0], udp[1]]),
                dst_port: u16::from_be_bytes([udp[2], udp[3]]),
            })
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != IPPROTO_UDP {
                return None;
            }
            let src_b: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_b: [u8; 16] = pkt[24..40].try_into().ok()?;
            let udp = &pkt[40..];
            Some(IpUdpMeta {
                is_ipv6: true,
                src_ip: IpAddr::V6(Ipv6Addr::from(src_b)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(dst_b)),
                src_port: u16::from_be_bytes([udp[0], udp[1]]),
                dst_port: u16::from_be_bytes([udp[2], udp[3]]),
            })
        }
        _ => None,
    }
}

/// Parses an IPv4 or IPv6 TCP packet header without heap allocation.
pub fn parse_ip_tcp(pkt: &[u8]) -> Option<IpTcpMeta> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => parse_ipv4_tcp(pkt),
        6 => parse_ipv6_tcp(pkt),
        _ => None,
    }
}

fn parse_ipv4_tcp(pkt: &[u8]) -> Option<IpTcpMeta> {
    if pkt.len() < 20 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl + 20 || total_len > pkt.len() {
        return None;
    }
    if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0 {
        return None;
    }
    if pkt[9] != IPPROTO_TCP {
        return None;
    }
    let tcp = &pkt[ihl..total_len];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() < tcp_hdr_len {
        return None;
    }
    Some(IpTcpMeta {
        is_ipv6: false,
        ip_hdr_len: ihl,
        total_len,
        src_ip: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
        dst_ip: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

fn parse_ipv6_tcp(pkt: &[u8]) -> Option<IpTcpMeta> {
    if pkt.len() < 60 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let total_len = 40usize.checked_add(payload_len)?;
    if payload_len < 20 || total_len > pkt.len() {
        return None;
    }
    // Note: simple direct TCP next-header check (no extension header chaining needed for standard TCP SYNs/data).
    if pkt[6] != IPPROTO_TCP {
        return None;
    }
    let tcp = &pkt[40..total_len];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() < tcp_hdr_len {
        return None;
    }
    let src_bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
    Some(IpTcpMeta {
        is_ipv6: true,
        ip_hdr_len: 40,
        total_len,
        src_ip: IpAddr::V6(Ipv6Addr::from(src_bytes)),
        dst_ip: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

/// Reflects an outbound app TCP packet (IPv4 or IPv6) toward the local relay port:
/// `(C_ip:C_port -> D_ip:D_port)` becomes `(D_ip:C_port -> C_ip:relay_port)`.
pub fn rewrite_client_to_relay(pkt: &mut [u8], meta: &IpTcpMeta, relay_port: u16) -> Option<()> {
    let ihl = meta.ip_hdr_len;
    if pkt.len() < ihl + 20 {
        return None;
    }
    if meta.is_ipv6 {
        let mut c = [0u8; 16];
        let mut d = [0u8; 16];
        c.copy_from_slice(&pkt[8..24]);
        d.copy_from_slice(&pkt[24..40]);
        pkt[8..24].copy_from_slice(&d);
        pkt[24..40].copy_from_slice(&c);
    } else {
        let mut c = [0u8; 4];
        let mut d = [0u8; 4];
        c.copy_from_slice(&pkt[12..16]);
        d.copy_from_slice(&pkt[16..20]);
        pkt[12..16].copy_from_slice(&d);
        pkt[16..20].copy_from_slice(&c);
    }
    pkt[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());
    Some(())
}

/// Reflects an outbound relay TCP packet (IPv4 or IPv6) back toward the app:
/// `(C_ip:relay_port -> D_ip:C_port)` becomes `(D_ip:orig_dst_port -> C_ip:C_port)`.
pub fn rewrite_relay_to_client(pkt: &mut [u8], meta: &IpTcpMeta, orig_dst_port: u16) -> Option<()> {
    let ihl = meta.ip_hdr_len;
    if pkt.len() < ihl + 20 {
        return None;
    }
    if meta.is_ipv6 {
        let mut c = [0u8; 16];
        let mut d = [0u8; 16];
        c.copy_from_slice(&pkt[8..24]);
        d.copy_from_slice(&pkt[24..40]);
        pkt[8..24].copy_from_slice(&d);
        pkt[24..40].copy_from_slice(&c);
    } else {
        let mut c = [0u8; 4];
        let mut d = [0u8; 4];
        c.copy_from_slice(&pkt[12..16]);
        d.copy_from_slice(&pkt[16..20]);
        pkt[12..16].copy_from_slice(&d);
        pkt[16..20].copy_from_slice(&c);
    }
    pkt[ihl..ihl + 2].copy_from_slice(&orig_dst_port.to_be_bytes());
    Some(())
}

/// Synthesizes an inbound IPv4 (40 bytes) or IPv6 (60 bytes) TCP `RST|ACK` packet from a SYN.
pub fn build_rst_from_syn(syn_pkt: &[u8]) -> Option<Vec<u8>> {
    let meta = parse_ip_tcp(syn_pkt)?;
    match (meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let mut rst = vec![0u8; 40];
            rst[0] = 0x45;
            rst[2..4].copy_from_slice(&40u16.to_be_bytes());
            rst[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            rst[8] = 64;
            rst[9] = IPPROTO_TCP;
            rst[12..16].copy_from_slice(&dst_v4.octets());
            rst[16..20].copy_from_slice(&src_v4.octets());

            write_rst_tcp(&mut rst[20..40], meta.dst_port, meta.src_port, meta.seq);
            recalc_checksums(&mut rst)?;
            Some(rst)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let mut rst = vec![0u8; 60];
            rst[0] = 0x60; // Version 6
            rst[4..6].copy_from_slice(&20u16.to_be_bytes()); // Payload len = 20 (TCP header)
            rst[6] = IPPROTO_TCP;
            rst[7] = 64; // Hop limit
            rst[8..24].copy_from_slice(&dst_v6.octets());
            rst[24..40].copy_from_slice(&src_v6.octets());

            write_rst_tcp(&mut rst[40..60], meta.dst_port, meta.src_port, meta.seq);
            recalc_checksums(&mut rst)?;
            Some(rst)
        }
        _ => None,
    }
}

fn write_rst_tcp(tcp: &mut [u8], src_port: u16, dst_port: u16, syn_seq: u32) {
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&0u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&syn_seq.wrapping_add(1).to_be_bytes());
    tcp[12] = 0x50; // Data offset = 5 (20 bytes)
    tcp[13] = TCP_FLAG_RST | TCP_FLAG_ACK;
    tcp[14..16].copy_from_slice(&0u16.to_be_bytes());
    tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
}

/// Computes and writes IPv4 header checksum (if IPv4) and TCP checksum (IPv4 or IPv6) in place.
pub fn recalc_checksums(pkt: &mut [u8]) -> Option<()> {
    let meta = parse_ip_tcp(pkt)?;
    let ihl = meta.ip_hdr_len;
    let total = meta.total_len;

    if !meta.is_ipv6 {
        pkt[10] = 0;
        pkt[11] = 0;
        let ip_csum = ones_complement_checksum(&pkt[..ihl], 0);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[ihl + 16] = 0;
        pkt[ihl + 17] = 0;
        let tcp_len = u16::try_from(total - ihl).ok()?;
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&pkt[12..16]);
        pseudo[4..8].copy_from_slice(&pkt[16..20]);
        pseudo[9] = IPPROTO_TCP;
        pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
        let tcp_csum = ones_complement_checksum(&pkt[ihl..total], sum_16bit_words(&pseudo));
        pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    } else {
        pkt[ihl + 16] = 0;
        pkt[ihl + 17] = 0;
        let tcp_len = u32::try_from(total - ihl).ok()?;
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&pkt[8..24]);
        pseudo[16..32].copy_from_slice(&pkt[24..40]);
        pseudo[32..36].copy_from_slice(&tcp_len.to_be_bytes());
        pseudo[39] = IPPROTO_TCP;
        let tcp_csum = ones_complement_checksum(&pkt[ihl..total], sum_16bit_words(&pseudo));
        pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    }
    Some(())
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

    fn make_syn_v4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, seq: u32) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 0x50;
        p[33] = TCP_FLAG_SYN;
        recalc_checksums(&mut p).unwrap();
        p
    }

    fn make_syn_v6(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, seq: u32) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&20u16.to_be_bytes());
        p[6] = IPPROTO_TCP;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40..42].copy_from_slice(&sport.to_be_bytes());
        p[42..44].copy_from_slice(&dport.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[52] = 0x50;
        p[53] = TCP_FLAG_SYN;
        recalc_checksums(&mut p).unwrap();
        p
    }

    #[test]
    fn ipv4_and_ipv6_reflect_and_rst_checksums() {
        // IPv4
        let c4 = Ipv4Addr::new(192, 168, 1, 5);
        let d4 = Ipv4Addr::new(93, 184, 216, 34);
        let mut syn4 = make_syn_v4(c4, 51000, d4, 443, 100);
        let m4 = parse_ip_tcp(&syn4).unwrap();
        let rst4 = build_rst_from_syn(&syn4).unwrap();
        let rm4 = parse_ip_tcp(&rst4).unwrap();
        assert_eq!(rm4.src_ip, IpAddr::V4(d4));
        assert_eq!(rm4.dst_ip, IpAddr::V4(c4));
        assert_eq!(rm4.ack, 101);
        assert_eq!(rm4.flags, TCP_FLAG_RST | TCP_FLAG_ACK);
        assert_eq!(ones_complement_checksum(&rst4[..20], 0), 0);

        rewrite_client_to_relay(&mut syn4, &m4, 40000).unwrap();
        let m4r = parse_ip_tcp(&syn4).unwrap();
        assert_eq!(m4r.src_ip, IpAddr::V4(d4));
        assert_eq!(m4r.dst_ip, IpAddr::V4(c4));
        assert_eq!(m4r.dst_port, 40000);

        // IPv6
        let c6: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let d6: Ipv6Addr = "2606:2800:220:1::248".parse().unwrap();
        let mut syn6 = make_syn_v6(c6, 52000, d6, 443, u32::MAX);
        let m6 = parse_ip_tcp(&syn6).unwrap();
        let rst6 = build_rst_from_syn(&syn6).unwrap();
        assert_eq!(rst6.len(), 60);
        let rm6 = parse_ip_tcp(&rst6).unwrap();
        assert!(rm6.is_ipv6);
        assert_eq!(rm6.src_ip, IpAddr::V6(d6));
        assert_eq!(rm6.dst_ip, IpAddr::V6(c6));
        assert_eq!(rm6.ack, 0);
        assert_eq!(rm6.flags, TCP_FLAG_RST | TCP_FLAG_ACK);

        // Validate IPv6 TCP checksum == 0
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&rst6[8..24]);
        pseudo[16..32].copy_from_slice(&rst6[24..40]);
        pseudo[32..36].copy_from_slice(&20u32.to_be_bytes());
        pseudo[39] = IPPROTO_TCP;
        assert_eq!(
            ones_complement_checksum(&rst6[40..60], sum_16bit_words(&pseudo)),
            0
        );

        rewrite_client_to_relay(&mut syn6, &m6, 40001).unwrap();
        let m6r = parse_ip_tcp(&syn6).unwrap();
        assert_eq!(m6r.src_ip, IpAddr::V6(d6));
        assert_eq!(m6r.dst_ip, IpAddr::V6(c6));
        assert_eq!(m6r.dst_port, 40001);

        let mut reply6 = make_syn_v6(c6, 40001, d6, 52000, 999);
        let rep6m = parse_ip_tcp(&reply6).unwrap();
        rewrite_relay_to_client(&mut reply6, &rep6m, 443).unwrap();
        let rep6r = parse_ip_tcp(&reply6).unwrap();
        assert_eq!(rep6r.src_ip, IpAddr::V6(d6));
        assert_eq!(rep6r.src_port, 443);
        assert_eq!(rep6r.dst_ip, IpAddr::V6(c6));
        assert_eq!(rep6r.dst_port, 52000);
        assert_eq!(packet_wire_len(&syn4), Some(40));
        assert_eq!(packet_wire_len(&syn6), Some(60));
    }
}
