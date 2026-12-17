//! Shared dual-stack (IPv4 + IPv6) NAT-like flow table between interceptor and relay.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use uuid::Uuid;

/// Key for looking up a flow from an outbound client packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientFlowKey {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

/// Key for looking up a flow from an outbound relay packet or relay `accept()`.
/// Includes `local_ip` (`C_ip`) so the relay verifies both peer address and local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelayPeerKey {
    pub local_ip: IpAddr,
    pub peer_ip: IpAddr,
    pub peer_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowState {
    HalfOpen = 0,
    Established = 1,
    Closing = 2,
}

impl FlowState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::HalfOpen,
            1 => Self::Established,
            _ => Self::Closing,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowTarget {
    Proxy(Uuid),
    Adapter(String),
}

impl FlowTarget {
    pub fn to_target(&self) -> crate::config::Target {
        match self {
            Self::Proxy(id) => crate::config::Target::Proxy(*id),
            Self::Adapter(id) => crate::config::Target::Adapter(id.clone()),
        }
    }
}

pub struct FlowEntry {
    pub id: u64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// Actual peer IP seen by the relay on `accept()` (normally `dst_ip`; `127.0.0.1` for `MockInterceptor`).
    pub relay_peer_ip: IpAddr,
    pub pid: u32,
    pub app_id: Option<Uuid>,
    pub target: FlowTarget,
    pub exe: String,
    state: AtomicU8,
    fin_from_client: AtomicBool,
    fin_from_relay: AtomicBool,
    last_activity_ms: AtomicU64,
    closed_at_ms: AtomicU64,
}

impl FlowEntry {
    pub fn orig_dst(&self) -> SocketAddr {
        SocketAddr::new(self.dst_ip, self.dst_port)
    }

    pub fn state(&self) -> FlowState {
        FlowState::from_u8(self.state.load(Ordering::Acquire))
    }

    pub fn touch(&self, now_ms: u64) {
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
    }

    pub fn mark_established(&self, now_ms: u64) {
        let _ = self.state.compare_exchange(
            FlowState::HalfOpen as u8,
            FlowState::Established as u8,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        self.touch(now_ms);
    }

    pub fn mark_fin(&self, from_client: bool, now_ms: u64) {
        self.touch(now_ms);
        if from_client {
            self.fin_from_client.store(true, Ordering::Release);
        } else {
            self.fin_from_relay.store(true, Ordering::Release);
        }
        if self.fin_from_client.load(Ordering::Acquire)
            && self.fin_from_relay.load(Ordering::Acquire)
        {
            self.mark_closing(now_ms);
        }
    }

    pub fn mark_rst(&self, now_ms: u64) {
        self.touch(now_ms);
        self.mark_closing(now_ms);
    }

    pub fn mark_closing(&self, now_ms: u64) {
        if self.state.swap(FlowState::Closing as u8, Ordering::AcqRel) != FlowState::Closing as u8 {
            self.closed_at_ms.store(now_ms, Ordering::Release);
        }
    }

    pub fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }
}

pub struct FlowInsert {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// Override peer IP seen by the relay (used only by `MockInterceptor` over loopback).
    pub relay_peer_ip_override: Option<IpAddr>,
    pub pid: u32,
    pub app_id: Option<Uuid>,
    pub target: FlowTarget,
    pub exe: String,
}

pub struct FlowTable {
    epoch: Instant,
    max_flows: usize,
    next_id: AtomicU64,
    by_client: DashMap<ClientFlowKey, Arc<FlowEntry>>,
    by_relay_peer: DashMap<RelayPeerKey, Arc<FlowEntry>>,
}

impl FlowTable {
    pub fn new(max_flows: usize) -> Self {
        Self {
            epoch: Instant::now(),
            max_flows: max_flows.max(16),
            next_id: AtomicU64::new(1),
            by_client: DashMap::new(),
            by_relay_peer: DashMap::new(),
        }
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn insert(&self, info: FlowInsert) -> Arc<FlowEntry> {
        let now_ms = self.now_ms();
        if self.by_client.len() >= self.max_flows {
            self.sweep_expired(
                Duration::from_secs(30),
                Duration::from_secs(300),
                Duration::from_secs(5),
            );
            if self.by_client.len() >= self.max_flows {
                self.evict_oldest();
            }
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let relay_peer_ip = info.relay_peer_ip_override.unwrap_or(info.dst_ip);
        let entry = Arc::new(FlowEntry {
            id,
            client_ip: info.client_ip,
            client_port: info.client_port,
            dst_ip: info.dst_ip,
            dst_port: info.dst_port,
            relay_peer_ip,
            pid: info.pid,
            app_id: info.app_id,
            target: info.target,
            exe: info.exe,
            state: AtomicU8::new(FlowState::HalfOpen as u8),
            fin_from_client: AtomicBool::new(false),
            fin_from_relay: AtomicBool::new(false),
            last_activity_ms: AtomicU64::new(now_ms),
            closed_at_ms: AtomicU64::new(0),
        });

        let c_key = ClientFlowKey {
            client_ip: info.client_ip,
            client_port: info.client_port,
            dst_ip: info.dst_ip,
            dst_port: info.dst_port,
        };
        let r_key = RelayPeerKey {
            local_ip: info.client_ip,
            peer_ip: relay_peer_ip,
            peer_port: info.client_port,
        };

        if let Some(prev) = self.by_relay_peer.insert(r_key, Arc::clone(&entry)) {
            let prev_c = ClientFlowKey {
                client_ip: prev.client_ip,
                client_port: prev.client_port,
                dst_ip: prev.dst_ip,
                dst_port: prev.dst_port,
            };
            if prev_c != c_key {
                self.by_client.remove(&prev_c);
            }
        }
        self.by_client.insert(c_key, Arc::clone(&entry));
        entry
    }

    #[inline]
    pub fn by_client(&self, key: &ClientFlowKey) -> Option<Arc<FlowEntry>> {
        self.by_client.get(key).map(|r| Arc::clone(r.value()))
    }

    #[inline]
    pub fn by_relay_peer(&self, key: &RelayPeerKey) -> Option<Arc<FlowEntry>> {
        self.by_relay_peer.get(key).map(|r| Arc::clone(r.value()))
    }

    pub fn len(&self) -> usize {
        self.by_client.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_client.is_empty()
    }

    pub fn clear(&self) {
        self.by_client.clear();
        self.by_relay_peer.clear();
    }

    pub fn sweep_expired(
        &self,
        half_open_ttl: Duration,
        established_ttl: Duration,
        closing_grace: Duration,
    ) -> usize {
        let now_ms = self.now_ms();
        let half_open_ms = u64::try_from(half_open_ttl.as_millis()).unwrap_or(u64::MAX);
        let established_ms = u64::try_from(established_ttl.as_millis()).unwrap_or(u64::MAX);
        let closing_ms = u64::try_from(closing_grace.as_millis()).unwrap_or(u64::MAX);

        let mut to_remove = Vec::new();
        for entry in self.by_client.iter() {
            let f = entry.value();
            let expired = match f.state() {
                FlowState::Closing => {
                    let closed_at = f.closed_at_ms.load(Ordering::Acquire);
                    now_ms.saturating_sub(closed_at) >= closing_ms
                }
                FlowState::HalfOpen => now_ms.saturating_sub(f.last_activity_ms()) >= half_open_ms,
                FlowState::Established => {
                    now_ms.saturating_sub(f.last_activity_ms()) >= established_ms
                }
            };
            if expired {
                to_remove.push((*entry.key(), Arc::clone(f)));
            }
        }

        let mut removed = 0;
        for (c_key, f) in to_remove {
            if self.by_client.remove(&c_key).is_some() {
                removed += 1;
            }
            let r_key = RelayPeerKey {
                local_ip: f.client_ip,
                peer_ip: f.relay_peer_ip,
                peer_port: f.client_port,
            };
            self.by_relay_peer
                .remove_if(&r_key, |_, v| Arc::ptr_eq(v, &f));
        }
        removed
    }

    fn evict_oldest(&self) {
        let oldest = self
            .by_client
            .iter()
            .min_by_key(|e| e.value().last_activity_ms())
            .map(|e| (*e.key(), Arc::clone(e.value())));

        if let Some((c_key, f)) = oldest {
            self.by_client.remove(&c_key);
            let r_key = RelayPeerKey {
                local_ip: f.client_ip,
                peer_ip: f.relay_peer_ip,
                peer_port: f.client_port,
            };
            self.by_relay_peer
                .remove_if(&r_key, |_, v| Arc::ptr_eq(v, &f));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn supports_ipv4_and_ipv6_and_capacity_eviction() {
        let table = FlowTable::new(16);
        let app_id = Uuid::new_v4();
        let proxy_id = Uuid::new_v4();

        let v4_client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let v4_dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let f4 = table.insert(FlowInsert {
            client_ip: v4_client,
            client_port: 40000,
            dst_ip: v4_dst,
            dst_port: 443,
            relay_peer_ip_override: None,
            pid: 100,
            app_id: Some(app_id),
            target: FlowTarget::Proxy(proxy_id),
            exe: "app.exe".into(),
        });

        let v6_client = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        let v6_dst = IpAddr::V6("2606:2800:220:1::248".parse::<Ipv6Addr>().unwrap());
        let _f6 = table.insert(FlowInsert {
            client_ip: v6_client,
            client_port: 40001,
            dst_ip: v6_dst,
            dst_port: 443,
            relay_peer_ip_override: None,
            pid: 101,
            app_id: Some(app_id),
            target: FlowTarget::Adapter("{WIFI}".into()),
            exe: "app6.exe".into(),
        });

        assert_eq!(table.len(), 2);
        let f6 = table
            .by_relay_peer(&RelayPeerKey {
                local_ip: v6_client,
                peer_ip: v6_dst,
                peer_port: 40001,
            })
            .unwrap();
        assert_eq!(f6.pid, 101);
        assert_eq!(f6.target, FlowTarget::Adapter("{WIFI}".into()));

        // Fill past capacity (16) and verify eviction keeps len <= 16
        for i in 0..20u16 {
            table.insert(FlowInsert {
                client_ip: v4_client,
                client_port: 50000 + i,
                dst_ip: v4_dst,
                dst_port: 80,
                relay_peer_ip_override: None,
                pid: 200 + u32::from(i),
                app_id: None,
                target: FlowTarget::Proxy(proxy_id),
                exe: "bulk.exe".into(),
            });
        }
        assert!(table.len() <= 16);

        // Closing + sweep removes entry
        f4.mark_rst(table.now_ms());
        table.sweep_expired(
            Duration::from_secs(30),
            Duration::from_secs(300),
            Duration::from_millis(0),
        );
        assert!(table
            .by_client(&ClientFlowKey {
                client_ip: v4_client,
                client_port: 40000,
                dst_ip: v4_dst,
                dst_port: 443,
            })
            .is_none());
    }
}
