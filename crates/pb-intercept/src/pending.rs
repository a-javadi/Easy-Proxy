//! Bounded, non-blocking pending-SYN queue for handling the SOCKET-vs-NETWORK PID race (Section 8.3).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketPidKey {
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub proto: u8,
}

#[derive(Debug, Clone)]
pub struct PendingSyn<A> {
    pub key: SocketPidKey,
    pub packet: Vec<u8>,
    pub addr: A,
    pub deadline: Instant,
}

pub struct PendingSynQueue<A> {
    max_entries: usize,
    timeout: Duration,
    inner: Mutex<Inner<A>>,
}

struct Inner<A> {
    by_key: HashMap<SocketPidKey, Vec<PendingSyn<A>>>,
    order: VecDeque<(Instant, SocketPidKey)>,
    count: usize,
}

impl<A> PendingSynQueue<A> {
    pub fn new(max_entries: usize, timeout: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            timeout,
            inner: Mutex::new(Inner {
                by_key: HashMap::new(),
                order: VecDeque::new(),
                count: 0,
            }),
        }
    }

    /// Parks a SYN. Returns `Err(item)` on overflow so caller passes it `Direct` (never drops).
    pub fn park(&self, key: SocketPidKey, packet: Vec<u8>, addr: A) -> Result<(), PendingSyn<A>> {
        let now = Instant::now();
        let item = PendingSyn {
            key,
            packet,
            addr,
            deadline: now + self.timeout,
        };
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.count >= self.max_entries {
            return Err(item);
        }
        guard.by_key.entry(key).or_default().push(item);
        guard.order.push_back((now + self.timeout, key));
        guard.count += 1;
        Ok(())
    }

    pub fn take_for_key(&self, key: &SocketPidKey) -> Vec<PendingSyn<A>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(items) = guard.by_key.remove(key) {
            guard.count = guard.count.saturating_sub(items.len());
            items
        } else {
            Vec::new()
        }
    }

    pub fn drain_expired(&self, now: Instant) -> Vec<PendingSyn<A>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut expired = Vec::new();
        while let Some(&(deadline, key)) = guard.order.front() {
            if deadline > now {
                break;
            }
            guard.order.pop_front();
            if let Some(list) = guard.by_key.get_mut(&key) {
                let mut keep = Vec::new();
                let mut removed = 0usize;
                for item in list.drain(..) {
                    if item.deadline <= now {
                        removed += 1;
                        expired.push(item);
                    } else {
                        keep.push(item);
                    }
                }
                if keep.is_empty() {
                    guard.by_key.remove(&key);
                } else {
                    *list = keep;
                }
                guard.count = guard.count.saturating_sub(removed);
            }
        }
        expired
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).count
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn deadline_and_overflow_behavior() {
        let q: PendingSynQueue<u8> = PendingSynQueue::new(2, Duration::from_millis(25));
        let k = |port| SocketPidKey {
            local_port: port,
            remote_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            remote_port: 443,
            proto: 6,
        };
        assert!(q.park(k(10), vec![1], 1).is_ok());
        assert!(q.park(k(11), vec![2], 2).is_ok());
        assert_eq!(q.park(k(12), vec![3], 3).unwrap_err().addr, 3);
        assert_eq!(q.len(), 2);

        let exp = q.drain_expired(Instant::now() + Duration::from_millis(50));
        assert_eq!(exp.len(), 2);
        assert!(q.is_empty());
    }
}
