//! Bounded, lock-free runtime circuit breaker that stops runaway packet/relay loops
//! (for example when an external VPN/TUN routes Easy-Proxy's own traffic back through WinDivert).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Configuration for [`LoopCircuitBreaker`].
#[derive(Debug, Clone, Copy)]
pub struct CircuitBreakerConfig {
    /// Sliding time window over which new connection bursts are counted.
    pub window: Duration,
    /// Maximum new connections allowed per `(pid, dst_ip, dst_port)` inside `window`.
    pub max_conns_per_window: u32,
    /// How long the breaker stays open (rejecting new matching flows) after tripping.
    pub cooldown: Duration,
    /// Hard cap on tracked keys to keep memory strictly bounded.
    pub max_entries: usize,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(2),
            max_conns_per_window: 64,
            cooldown: Duration::from_secs(10),
            max_entries: 4096,
        }
    }
}

/// Outcome of checking a new relayed flow against [`LoopCircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerDecision {
    /// Connection is within normal burst limits.
    Allow,
    /// Burst threshold exceeded; breaker just tripped open (caller should emit one warning and drop/RST).
    TrippedNow,
    /// Breaker is already open in cooldown (caller should silently drop/RST without spamming logs).
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BreakerKey {
    pid: u32,
    dst_ip: IpAddr,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    window_start: Instant,
    count: u32,
    open_until: Option<Instant>,
}

/// Per-`(pid, dst_ip, dst_port)` burst detector that trips open on suspected forwarding loops.
pub struct LoopCircuitBreaker {
    cfg: CircuitBreakerConfig,
    buckets: DashMap<BreakerKey, Bucket>,
}

impl Default for LoopCircuitBreaker {
    fn default() -> Self {
        Self::new(CircuitBreakerConfig::default())
    }
}

impl LoopCircuitBreaker {
    pub fn new(cfg: CircuitBreakerConfig) -> Self {
        Self {
            cfg,
            buckets: DashMap::new(),
        }
    }

    /// Checks a new flow at the current monotonic clock instant.
    pub fn check(&self, pid: u32, dst: SocketAddr) -> BreakerDecision {
        self.check_at(pid, dst, Instant::now())
    }

    /// Checks a new flow at an explicit `now` timestamp (deterministic for unit tests).
    pub fn check_at(&self, pid: u32, dst: SocketAddr, now: Instant) -> BreakerDecision {
        if self.cfg.max_conns_per_window == 0 {
            return BreakerDecision::Allow;
        }

        let key = BreakerKey {
            pid,
            dst_ip: dst.ip(),
            dst_port: dst.port(),
        };

        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.cfg.max_entries {
            self.prune_expired(now);
            if self.buckets.len() >= self.cfg.max_entries {
                // Fail open rather than breaking unrelated traffic when flooded with distinct destinations.
                return BreakerDecision::Allow;
            }
        }

        let mut entry = self.buckets.entry(key).or_insert(Bucket {
            window_start: now,
            count: 0,
            open_until: None,
        });

        if let Some(until) = entry.open_until {
            if now < until {
                return BreakerDecision::Open;
            }
            // Cooldown elapsed: reset window and give the flow a fresh chance.
            entry.open_until = None;
            entry.window_start = now;
            entry.count = 1;
            return BreakerDecision::Allow;
        }

        if now.saturating_duration_since(entry.window_start) >= self.cfg.window {
            entry.window_start = now;
            entry.count = 1;
            return BreakerDecision::Allow;
        }

        entry.count = entry.count.saturating_add(1);
        if entry.count > self.cfg.max_conns_per_window {
            entry.open_until = Some(now + self.cfg.cooldown);
            return BreakerDecision::TrippedNow;
        }

        BreakerDecision::Allow
    }

    /// Removes stale entries whose window and cooldown have both expired.
    pub fn prune_expired(&self, now: Instant) {
        let window = self.cfg.window;
        self.buckets.retain(|_, b| match b.open_until {
            Some(until) => now < until,
            None => now.saturating_duration_since(b.window_start) < window,
        });
    }

    pub fn clear(&self) {
        self.buckets.clear();
    }

    pub fn config(&self) -> CircuitBreakerConfig {
        self.cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trips_once_then_recovers_after_cooldown() {
        let cb = LoopCircuitBreaker::new(CircuitBreakerConfig {
            window: Duration::from_secs(2),
            max_conns_per_window: 3,
            cooldown: Duration::from_secs(5),
            max_entries: 64,
        });
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let t0 = Instant::now();

        assert_eq!(cb.check_at(42, dst, t0), BreakerDecision::Allow);
        assert_eq!(
            cb.check_at(42, dst, t0 + Duration::from_millis(100)),
            BreakerDecision::Allow
        );
        assert_eq!(
            cb.check_at(42, dst, t0 + Duration::from_millis(200)),
            BreakerDecision::Allow
        );
        assert_eq!(
            cb.check_at(42, dst, t0 + Duration::from_millis(300)),
            BreakerDecision::TrippedNow
        );
        assert_eq!(
            cb.check_at(42, dst, t0 + Duration::from_millis(400)),
            BreakerDecision::Open
        );

        // Unrelated PID or destination is unaffected.
        assert_eq!(
            cb.check_at(99, dst, t0 + Duration::from_millis(400)),
            BreakerDecision::Allow
        );
        assert_eq!(
            cb.check_at(
                42,
                "8.8.8.8:443".parse().unwrap(),
                t0 + Duration::from_millis(400)
            ),
            BreakerDecision::Allow
        );

        // After cooldown expires, traffic is allowed again.
        assert_eq!(
            cb.check_at(42, dst, t0 + Duration::from_secs(6)),
            BreakerDecision::Allow
        );
    }

    #[test]
    fn resets_window_without_tripping_for_steady_rate() {
        let cb = LoopCircuitBreaker::new(CircuitBreakerConfig {
            window: Duration::from_secs(1),
            max_conns_per_window: 2,
            cooldown: Duration::from_secs(5),
            max_entries: 64,
        });
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let t0 = Instant::now();

        assert_eq!(cb.check_at(1, dst, t0), BreakerDecision::Allow);
        assert_eq!(
            cb.check_at(1, dst, t0 + Duration::from_millis(500)),
            BreakerDecision::Allow
        );
        assert_eq!(
            cb.check_at(1, dst, t0 + Duration::from_millis(1100)),
            BreakerDecision::Allow
        );
    }
}
