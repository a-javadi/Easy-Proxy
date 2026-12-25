//! Pure cross-platform policy, flow tracking, and IPv4 packet rewrite helpers
//! for Windows Mobile Hotspot forwarding (`WINDIVERT_LAYER_NETWORK_FORWARD`, Phase 3).
//!
//! Packet flow for a Hotspot client `C_ip:C_port` connecting to `D_ip:D_port`
//! behind the Hotspot gateway `G_ip` (typically `192.168.137.1`):
//! 1. Forwarded client -> internet (`C_ip:C_port -> D_ip:D_port`):
//!    rewritten to `C_ip:C_port -> G_ip:relay_port` and injected **inbound**
//!    on `WINDIVERT_LAYER_NETWORK` at `hotspot_if_idx`.
//! 2. Local relay -> client (`G_ip:relay_port -> C_ip:C_port`):
//!    rewritten to `D_ip:D_port -> C_ip:C_port` and injected **outbound**
//!    on `WINDIVERT_LAYER_NETWORK` at `hotspot_if_idx`.
//!
//! Because `C_ip` is preserved as the relay's peer address, multiple Hotspot devices
//! using the exact same ephemeral source port never collide in `RelayPeerKey` or
//! `ForwardFlowTable`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use ipnet::{IpNet, Ipv4Net};
use pb_core::HotspotUdpPolicy;

use crate::packet::IpTcpMeta;

/// Default subnet assigned by Windows Mobile Hotspot / ICS.
pub const DEFAULT_HOTSPOT_SUBNET: &str = "192.168.137.0/24";

/// Maximum concurrent forwarded Hotspot TCP flows tracked in memory.
pub const MAX_FORWARD_FLOWS: usize = 4096;

/// Parses a Hotspot IPv4 CIDR string (falling back to [`DEFAULT_HOTSPOT_SUBNET`] when `None`).
pub fn hotspot_client_subnet(cidr: Option<&str>) -> Option<Ipv4Net> {
    let raw = cidr.unwrap_or(DEFAULT_HOTSPOT_SUBNET).trim();
    let net = raw.parse::<Ipv4Net>().ok()?;
    if net.prefix_len() > 30 {
        return None;
    }
    Some(net)
}

/// Computes the Hotspot gateway IPv4 (first host address, e.g. `192.168.137.1`).
pub fn hotspot_gateway_ip(subnet: Ipv4Net) -> Ipv4Addr {
    let base = u32::from(subnet.network());
    Ipv4Addr::from(base.saturating_add(1))
}

/// Returns `true` when `ip` is a valid Hotspot client IPv4 inside `subnet`
/// (excluding network address, gateway `.1`, and broadcast address).
pub fn is_hotspot_client_ip(ip: IpAddr, subnet: Ipv4Net) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    if !subnet.contains(&v4) {
        return false;
    }
    let gw = hotspot_gateway_ip(subnet);
    v4 != subnet.network() && v4 != gw && v4 != subnet.broadcast()
}

/// Returns `true` when destination `ip` must bypass proxy forwarding.
pub fn is_bypassed_destination(ip: IpAddr, proxy_lan: bool, bypass_cidrs: &[IpNet]) -> bool {
    let always_direct = match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
        }
    };
    if always_direct {
        return true;
    }
    if !proxy_lan {
        let is_private = match ip {
            IpAddr::V4(v4) => {
                v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
            }
            IpAddr::V6(v6) => is_ula_v6(v6),
        };
        if is_private {
            return true;
        }
    }
    bypass_cidrs.iter().any(|net| net.contains(&ip))
}

#[inline]
fn is_ula_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

/// Action to take for a forwarded UDP packet originating from a Hotspot client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardUdpAction {
    /// Leave untouched (e.g. DNS when no custom Hotspot DNS server is configured).
    PassThrough,
    /// Silently drop QUIC (`UDP/443`) so browsers fall back to TCP/HTTP2 through the proxy.
    DropQuic,
    /// Intercept `UDP/53` and answer through the configured Hotspot `DnsServer`.
    ForwardDns,
    /// Drop non-DNS, non-QUIC UDP (fail-closed default).
    BlockUdp,
    /// Forward non-DNS, non-QUIC UDP directly.
    DirectUdp,
}

/// Classifies an outbound Hotspot client UDP packet by destination port and policy.
pub fn classify_hotspot_udp(
    dst_port: u16,
    block_quic: bool,
    has_hotspot_dns: bool,
    udp_policy: HotspotUdpPolicy,
) -> ForwardUdpAction {
    if dst_port == 443 && block_quic {
        return ForwardUdpAction::DropQuic;
    }
    if dst_port == 53 {
        return if has_hotspot_dns {
            ForwardUdpAction::ForwardDns
        } else {
            ForwardUdpAction::PassThrough
        };
    }
    match udp_policy {
        HotspotUdpPolicy::Block => ForwardUdpAction::BlockUdp,
        HotspotUdpPolicy::Direct => ForwardUdpAction::DirectUdp,
    }
}

/// Builds the WinDivert `NETWORK_FORWARD` filter expression scoped strictly to `subnet`.
pub fn build_forward_filter(subnet: Ipv4Net) -> String {
    let first_client = Ipv4Addr::from(u32::from(subnet.network()).saturating_add(2));
    let last_client = Ipv4Addr::from(u32::from(subnet.broadcast()).saturating_sub(1));
    format!("ip.SrcAddr >= {first_client} and ip.SrcAddr <= {last_client} and (tcp or udp)")
}

/// Key for client -> internet forwarded packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForwardClientKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

/// Key for relay -> client return packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForwardRelayKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
}

/// Tracked mapping for one forwarded Hotspot TCP flow.
#[derive(Debug, Clone, Copy)]
pub struct ForwardFlowEntry {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
    pub gateway_ip: Ipv4Addr,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub last_activity_ms: u64,
}

/// Bounded dual-index table mapping active forwarded Hotspot TCP flows.
pub struct ForwardFlowTable {
    epoch: Instant,
    max_flows: usize,
    by_client: DashMap<ForwardClientKey, Arc<ForwardFlowEntry>>,
    by_relay: DashMap<ForwardRelayKey, Arc<ForwardFlowEntry>>,
}

impl Default for ForwardFlowTable {
    fn default() -> Self {
        Self::new(MAX_FORWARD_FLOWS)
    }
}

/// Parameters for inserting a forwarded Hotspot TCP flow into [`ForwardFlowTable`].
#[derive(Debug, Clone, Copy)]
pub struct ForwardFlowInsert {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
    pub gateway_ip: Ipv4Addr,
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

impl ForwardFlowTable {
    pub fn new(max_flows: usize) -> Self {
        Self {
            epoch: Instant::now(),
            max_flows: max_flows.max(16),
            by_client: DashMap::new(),
            by_relay: DashMap::new(),
        }
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn insert(&self, info: ForwardFlowInsert) -> Arc<ForwardFlowEntry> {
        if self.by_relay.len() >= self.max_flows {
            self.sweep_older_than(Duration::from_secs(120));
        }
        let entry = Arc::new(ForwardFlowEntry {
            client_ip: info.client_ip,
            client_port: info.client_port,
            orig_dst_ip: info.orig_dst_ip,
            orig_dst_port: info.orig_dst_port,
            gateway_ip: info.gateway_ip,
            if_idx: info.if_idx,
            sub_if_idx: info.sub_if_idx,
            last_activity_ms: self.now_ms(),
        });
        let c_key = ForwardClientKey {
            client_ip: info.client_ip,
            client_port: info.client_port,
            dst_ip: info.orig_dst_ip,
            dst_port: info.orig_dst_port,
        };
        let r_key = ForwardRelayKey {
            client_ip: info.client_ip,
            client_port: info.client_port,
        };
        self.by_client.insert(c_key, Arc::clone(&entry));
        self.by_relay.insert(r_key, Arc::clone(&entry));
        entry
    }

    pub fn lookup_client(&self, key: &ForwardClientKey) -> Option<Arc<ForwardFlowEntry>> {
        self.by_client.get(key).map(|e| Arc::clone(e.value()))
    }

    pub fn lookup_relay(
        &self,
        client_ip: IpAddr,
        client_port: u16,
    ) -> Option<Arc<ForwardFlowEntry>> {
        let IpAddr::V4(v4) = client_ip else {
            return None;
        };
        self.by_relay
            .get(&ForwardRelayKey {
                client_ip: v4,
                client_port,
            })
            .map(|e| Arc::clone(e.value()))
    }

    pub fn remove_client(&self, key: &ForwardClientKey) {
        if let Some((_, entry)) = self.by_client.remove(key) {
            self.by_relay.remove(&ForwardRelayKey {
                client_ip: entry.client_ip,
                client_port: entry.client_port,
            });
        }
    }

    pub fn sweep_older_than(&self, max_age: Duration) {
        let now = self.now_ms();
        let cutoff = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
        let stale: Vec<ForwardClientKey> = self
            .by_client
            .iter()
            .filter(|e| now.saturating_sub(e.value().last_activity_ms) > cutoff)
            .map(|e| *e.key())
            .collect();
        for key in stale {
            self.remove_client(&key);
        }
    }

    pub fn clear(&self) {
        self.by_client.clear();
        self.by_relay.clear();
    }

    pub fn len(&self) -> usize {
        self.by_relay.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_relay.is_empty()
    }
}

/// Rewrites an IPv4 forwarded packet from a Hotspot client toward the local relay:
/// `(C_ip:C_port -> D_ip:D_port)` becomes `(C_ip:C_port -> gateway_ip:relay_port)`.
///
/// Caller must recompute IP/TCP checksums before injecting inbound on `NETWORK`.
pub fn rewrite_forward_client_to_relay(
    pkt: &mut [u8],
    meta: &IpTcpMeta,
    gateway_ip: Ipv4Addr,
    relay_port: u16,
) -> Option<()> {
    if meta.is_ipv6 || meta.ip_hdr_len < 20 || pkt.len() < meta.ip_hdr_len + 20 {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = meta.ip_hdr_len;
    pkt[16..20].copy_from_slice(&gateway_ip.octets());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());
    Some(())
}

/// Rewrites an IPv4 reply packet from the local relay back toward a Hotspot client:
/// `(gateway_ip:relay_port -> C_ip:C_port)` becomes `(orig_dst_ip:orig_dst_port -> C_ip:C_port)`.
///
/// Caller must recompute IP/TCP checksums before injecting outbound on `hotspot_if_idx`.
pub fn rewrite_forward_relay_to_client(
    pkt: &mut [u8],
    meta: &IpTcpMeta,
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
) -> Option<()> {
    if meta.is_ipv6 || meta.ip_hdr_len < 20 || pkt.len() < meta.ip_hdr_len + 20 {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = meta.ip_hdr_len;
    pkt[12..16].copy_from_slice(&orig_dst_ip.octets());
    pkt[ihl..ihl + 2].copy_from_slice(&orig_dst_port.to_be_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        parse_ip_tcp, recalc_checksums, verify_checksums, IPPROTO_TCP, TCP_FLAG_SYN,
    };

    fn make_ipv4_tcp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, flags: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        recalc_checksums(&mut pkt).unwrap();
        pkt
    }

    #[test]
    fn subnet_gateway_client_ip_and_filter_work() {
        let subnet = hotspot_client_subnet(None).unwrap();
        assert_eq!(hotspot_gateway_ip(subnet), Ipv4Addr::new(192, 168, 137, 1));
        assert!(!is_hotspot_client_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 137, 0)),
            subnet
        ));
        assert!(!is_hotspot_client_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1)),
            subnet
        ));
        assert!(!is_hotspot_client_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 137, 255)),
            subnet
        ));
        assert!(is_hotspot_client_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 137, 42)),
            subnet
        ));
        assert!(!is_hotspot_client_ip(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            subnet
        ));
        assert_eq!(
            build_forward_filter(subnet),
            "ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254 and (tcp or udp)"
        );
    }

    #[test]
    fn udp_classification_handles_quic_dns_and_default_policy() {
        assert_eq!(
            classify_hotspot_udp(443, true, true, HotspotUdpPolicy::Direct),
            ForwardUdpAction::DropQuic
        );
        assert_eq!(
            classify_hotspot_udp(443, false, false, HotspotUdpPolicy::Direct),
            ForwardUdpAction::DirectUdp
        );
        assert_eq!(
            classify_hotspot_udp(53, true, true, HotspotUdpPolicy::Block),
            ForwardUdpAction::ForwardDns
        );
        assert_eq!(
            classify_hotspot_udp(53, true, false, HotspotUdpPolicy::Block),
            ForwardUdpAction::PassThrough
        );
        assert_eq!(
            classify_hotspot_udp(123, true, false, HotspotUdpPolicy::Block),
            ForwardUdpAction::BlockUdp
        );
        assert_eq!(
            classify_hotspot_udp(123, true, false, HotspotUdpPolicy::Direct),
            ForwardUdpAction::DirectUdp
        );
    }

    #[test]
    fn forward_packet_rewrite_roundtrip_and_checksums() {
        let client = Ipv4Addr::new(192, 168, 137, 10);
        let gw = Ipv4Addr::new(192, 168, 137, 1);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let relay_port = 45678;

        let mut pkt = make_ipv4_tcp(client, 54321, dst, 443, TCP_FLAG_SYN);
        let meta = parse_ip_tcp(&pkt).unwrap();
        rewrite_forward_client_to_relay(&mut pkt, &meta, gw, relay_port).unwrap();
        recalc_checksums(&mut pkt).unwrap();
        assert!(verify_checksums(&pkt));
        let m_fwd = parse_ip_tcp(&pkt).unwrap();
        assert_eq!(m_fwd.src_ip, IpAddr::V4(client));
        assert_eq!(m_fwd.src_port, 54321);
        assert_eq!(m_fwd.dst_ip, IpAddr::V4(gw));
        assert_eq!(m_fwd.dst_port, relay_port);

        let mut reply = make_ipv4_tcp(gw, relay_port, client, 54321, TCP_FLAG_SYN | 0x10);
        let rm = parse_ip_tcp(&reply).unwrap();
        rewrite_forward_relay_to_client(&mut reply, &rm, dst, 443).unwrap();
        recalc_checksums(&mut reply).unwrap();
        assert!(verify_checksums(&reply));
        let m_ret = parse_ip_tcp(&reply).unwrap();
        assert_eq!(m_ret.src_ip, IpAddr::V4(dst));
        assert_eq!(m_ret.src_port, 443);
        assert_eq!(m_ret.dst_ip, IpAddr::V4(client));
        assert_eq!(m_ret.dst_port, 54321);
    }

    #[test]
    fn forward_flow_table_isolates_multiple_clients_on_same_port() {
        let table = ForwardFlowTable::new(32);
        let gw = Ipv4Addr::new(192, 168, 137, 1);
        let c1 = Ipv4Addr::new(192, 168, 137, 10);
        let c2 = Ipv4Addr::new(192, 168, 137, 11);
        let d1 = Ipv4Addr::new(1, 1, 1, 1);
        let d2 = Ipv4Addr::new(8, 8, 8, 8);

        table.insert(ForwardFlowInsert {
            client_ip: c1,
            client_port: 50000,
            orig_dst_ip: d1,
            orig_dst_port: 443,
            gateway_ip: gw,
            if_idx: 7,
            sub_if_idx: 0,
        });
        table.insert(ForwardFlowInsert {
            client_ip: c2,
            client_port: 50000,
            orig_dst_ip: d2,
            orig_dst_port: 80,
            gateway_ip: gw,
            if_idx: 7,
            sub_if_idx: 0,
        });
        assert_eq!(table.len(), 2);

        assert_eq!(
            table
                .lookup_relay(IpAddr::V4(c1), 50000)
                .unwrap()
                .orig_dst_ip,
            d1
        );
        assert_eq!(
            table
                .lookup_relay(IpAddr::V4(c2), 50000)
                .unwrap()
                .orig_dst_ip,
            d2
        );
        assert!(table
            .lookup_relay(IpAddr::V4(Ipv4Addr::new(192, 168, 137, 99)), 50000)
            .is_none());

        table.remove_client(&ForwardClientKey {
            client_ip: c1,
            client_port: 50000,
            dst_ip: d1,
            dst_port: 443,
        });
        assert_eq!(table.len(), 1);
    }
}
