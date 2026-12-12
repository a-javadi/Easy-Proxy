//! Shared NAT-like flow table and non-blocking pending-SYN queue.
//!
//! Pure Rust and OS-independent so all expiration, lookup, and overflow behaviors
//! can be unit-tested on any platform.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Key for looking up a flow from an outbound client packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientFlowKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

/// Key for looking up a flow from an outbound relay packet or a relay `accept()`.
/// Includes `local_ip` (`C_ip`) so the relay verifies both peer address and local interface IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelayPeerKey {
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
}

/// Key for matching WinDivert SOCKET `CONNECT` events to outbound TCP SYNs.
/// Intentionally omits `local_addr` because unbound sockets may report `0.0.0.0` at ALE connect time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketPidKey {
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub proto: u8,
}

pub const FLOW_HALF_OPEN: u8 = 0;
pub const FLOW_ESTABLISHED: u8 = 1;
pub const FLOW_CLOSING: u8 = 2;

pub struct FlowEntry {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub pid: u32,
    pub exe: String,
    state: AtomicU8,
    fin_from_client: AtomicBool,
    fin_from_relay: AtomicBool,
    last_activity_ms: AtomicU64,
    closed_at_ms: AtomicU64,
}

impl FlowEntry {
    pub fn touch(&self, now_ms: u64) {
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
    }

    pub fn mark_established(&self, now_ms: u64) {
        let _ = self.state.compare_exchange(
            FLOW_HALF_OPEN,
            FLOW_ESTABLISHED,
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

    fn mark_closing(&self, now_ms: u64) {
        if self.state.swap(FLOW_CLOSING, Ordering::AcqRel) != FLOW_CLOSING {
            self.closed_at_ms.store(now_ms, Ordering::Release);
        }
    }

    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    pub fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }
}

pub struct FlowTable {
    epoch: Instant,
    max_flows: usize,
    by_client: DashMap<ClientFlowKey, Arc<FlowEntry>>,
    by_relay_peer: DashMap<RelayPeerKey, Arc<FlowEntry>>,
}

impl FlowTable {
    pub fn new(max_flows: usize) -> Self {
        Self {
            epoch: Instant::now(),
            max_flows: max_flows.max(16),
            by_client: DashMap::new(),
            by_relay_peer: DashMap::new(),
        }
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn insert(
        &self,
        client_ip: Ipv4Addr,
        client_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        pid: u32,
        exe: String,
    ) -> Arc<FlowEntry> {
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

        let entry = Arc::new(FlowEntry {
            client_ip,
            client_port,
            dst_ip,
            dst_port,
            pid,
            exe,
            state: AtomicU8::new(FLOW_HALF_OPEN),
            fin_from_client: AtomicBool::new(false),
            fin_from_relay: AtomicBool::new(false),
            last_activity_ms: AtomicU64::new(now_ms),
            closed_at_ms: AtomicU64::new(0),
        });

        let c_key = ClientFlowKey {
            client_ip,
            client_port,
            dst_ip,
            dst_port,
        };
        let r_key = RelayPeerKey {
            local_ip: client_ip,
            peer_ip: dst_ip,
            peer_port: client_port,
        };

        // If an older entry occupied the relay peer key (rapid port reuse), clean up its client key.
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

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_client.len()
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
                FLOW_CLOSING => {
                    let closed_at = f.closed_at_ms.load(Ordering::Acquire);
                    now_ms.saturating_sub(closed_at) >= closing_ms
                }
                FLOW_HALF_OPEN => now_ms.saturating_sub(f.last_activity_ms()) >= half_open_ms,
                _ => now_ms.saturating_sub(f.last_activity_ms()) >= established_ms,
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
                peer_ip: f.dst_ip,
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
                peer_ip: f.dst_ip,
                peer_port: f.client_port,
            };
            self.by_relay_peer
                .remove_if(&r_key, |_, v| Arc::ptr_eq(v, &f));
        }
    }
}

/// A parked outbound SYN packet waiting briefly for its SOCKET `CONNECT` event.
#[derive(Debug, Clone)]
pub struct PendingSyn<A> {
    pub key: SocketPidKey,
    pub packet: Vec<u8>,
    pub addr: A,
    pub deadline: Instant,
}

/// Bounded, non-blocking queue for outbound SYNs whose PID is not yet known.
/// On overflow, returns the packet immediately so the caller passes it `Direct` (never drops).
pub struct PendingSynQueue<A> {
    max_entries: usize,
    timeout: Duration,
    inner: Mutex<PendingInner<A>>,
}

struct PendingInner<A> {
    by_key: HashMap<SocketPidKey, Vec<PendingSyn<A>>>,
    order: VecDeque<(Instant, SocketPidKey)>,
    count: usize,
}

impl<A> PendingSynQueue<A> {
    pub fn new(max_entries: usize, timeout: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            timeout,
            inner: Mutex::new(PendingInner {
                by_key: HashMap::new(),
                order: VecDeque::new(),
                count: 0,
            }),
        }
    }

    /// Parks a SYN packet. Returns `Err(item)` if the queue is full so the caller can send it `Direct`.
    pub fn park(&self, key: SocketPidKey, packet: Vec<u8>, addr: A) -> Result<(), PendingSyn<A>> {
        let now = Instant::now();
        let item = PendingSyn {
            key,
            packet,
            addr,
            deadline: now + self.timeout,
        };
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.count >= self.max_entries {
            return Err(item);
        }
        guard.by_key.entry(key).or_default().push(item);
        guard.order.push_back((now + self.timeout, key));
        guard.count += 1;
        Ok(())
    }

    /// Immediately removes and returns all parked SYNs matching `key` (called when a SOCKET `CONNECT` arrives).
    pub fn take_for_key(&self, key: &SocketPidKey) -> Vec<PendingSyn<A>> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(items) = guard.by_key.remove(key) {
            guard.count = guard.count.saturating_sub(items.len());
            items
        } else {
            Vec::new()
        }
    }

    /// Drains all parked SYNs whose deadline has passed.
    pub fn drain_expired(&self, now: Instant) -> Vec<PendingSyn<A>> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut expired = Vec::new();

        while let Some(&(deadline, key)) = guard.order.front() {
            if deadline > now {
                break;
            }
            guard.order.pop_front();
            if let Some(list) = guard.by_key.get_mut(&key) {
                let mut still_pending = Vec::new();
                let mut removed = 0usize;
                for item in list.drain(..) {
                    if item.deadline <= now {
                        removed += 1;
                        expired.push(item);
                    } else {
                        still_pending.push(item);
                    }
                }
                if still_pending.is_empty() {
                    guard.by_key.remove(&key);
                } else {
                    *list = still_pending;
                }
                guard.count = guard.count.saturating_sub(removed);
            }
        }
        expired
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_table_both_directions_and_eviction() {
        let table = FlowTable::new(16);
        let c_ip = Ipv4Addr::new(192, 168, 0, 10);
        let d_ip = Ipv4Addr::new(93, 184, 216, 34);

        let f = table.insert(c_ip, 50000, d_ip, 443, 1234, "curl.exe".into());
        assert_eq!(table.len(), 1);

        let by_c = table
            .by_client(&ClientFlowKey {
                client_ip: c_ip,
                client_port: 50000,
                dst_ip: d_ip,
                dst_port: 443,
            })
            .unwrap();
        assert_eq!(by_c.pid, 1234);

        let by_r = table
            .by_relay_peer(&RelayPeerKey {
                local_ip: c_ip,
                peer_ip: d_ip,
                peer_port: 50000,
            })
            .unwrap();
        assert_eq!(by_r.dst_port, 443);

        // Wrong local_ip must not match
        assert!(table
            .by_relay_peer(&RelayPeerKey {
                local_ip: Ipv4Addr::new(10, 0, 0, 1),
                peer_ip: d_ip,
                peer_port: 50000,
            })
            .is_none());

        // Mark RST and sweep with zero grace
        f.mark_rst(table.now_ms());
        let removed = table.sweep_expired(
            Duration::from_secs(30),
            Duration::from_secs(300),
            Duration::from_millis(0),
        );
        assert_eq!(removed, 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn pending_syn_queue_early_take_expiry_and_overflow() {
        let q: PendingSynQueue<u32> = PendingSynQueue::new(2, Duration::from_millis(20));
        let k1 = SocketPidKey {
            local_port: 1001,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
            proto: 6,
        };
        let k2 = SocketPidKey {
            local_port: 1002,
            ..k1
        };
        let k3 = SocketPidKey {
            local_port: 1003,
            ..k1
        };

        assert!(q.park(k1, vec![1], 10).is_ok());
        assert!(q.park(k2, vec![2], 20).is_ok());
        // Overflow returns Err with the packet so caller can pass it Direct
        let overflow = q.park(k3, vec![3], 30).unwrap_err();
        assert_eq!(overflow.addr, 30);
        assert_eq!(q.len(), 2);

        // Early release for k1
        let taken = q.take_for_key(&k1);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].addr, 10);
        assert_eq!(q.len(), 1);

        // Expiry for k2
        let expired = q.drain_expired(Instant::now() + Duration::from_millis(50));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].addr, 20);
        assert_eq!(q.len(), 0);
    }
}
