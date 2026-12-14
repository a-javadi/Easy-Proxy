//! Lock-free decision engine implementing Section 7 evaluation order.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use dashmap::DashSet;
use ipnet::IpNet;
use uuid::Uuid;

use crate::config::{Config, ConfigError, Target};
use crate::events::{Event, EventSink};
use crate::intercept::{Decider, Decision, NewConn};
use crate::tracker::ProcessTracker;

struct CompiledRules {
    proxy_ids: HashSet<Uuid>,
    app_targets: HashMap<Uuid, Target>,
    proxy_lan: bool,
    bypass_cidrs: Vec<IpNet>,
    fail_closed: bool,
}

impl CompiledRules {
    fn compile(cfg: &Config) -> Result<Self, ConfigError> {
        cfg.validate()?;
        let proxy_ids = cfg.proxies.iter().map(|p| p.id).collect();
        let app_targets = cfg.apps.iter().map(|a| (a.id, a.target)).collect();
        let mut bypass_cidrs = Vec::with_capacity(cfg.settings.bypass_cidrs.len());
        for s in &cfg.settings.bypass_cidrs {
            bypass_cidrs.push(s.parse::<IpNet>().map_err(|e| ConfigError::InvalidCidr {
                cidr: s.clone(),
                reason: e.to_string(),
            })?);
        }
        Ok(Self {
            proxy_ids,
            app_targets,
            proxy_lan: cfg.settings.proxy_lan,
            bypass_cidrs,
            fail_closed: cfg.settings.fail_closed,
        })
    }
}

/// Hot-reloadable, lock-free rule engine.
pub struct RuleEngine {
    own_pid: u32,
    tracker: Arc<ProcessTracker>,
    events: EventSink,
    compiled: ArcSwap<CompiledRules>,
    /// PIDs currently listening on configured local (loopback) proxy ports (loop guard, S6).
    local_proxy_pids: ArcSwap<HashSet<u32>>,
    /// Tracks PIDs for which we already emitted a loop-guard warning to avoid log spam.
    warned_loop_pids: DashSet<u32>,
}

impl RuleEngine {
    pub fn new(
        own_pid: u32,
        cfg: &Config,
        tracker: Arc<ProcessTracker>,
        events: EventSink,
    ) -> Result<Self, ConfigError> {
        let compiled = CompiledRules::compile(cfg)?;
        tracker.set_rules(&cfg.apps);
        Ok(Self {
            own_pid,
            tracker,
            events,
            compiled: ArcSwap::from_pointee(compiled),
            local_proxy_pids: ArcSwap::from_pointee(HashSet::new()),
            warned_loop_pids: DashSet::new(),
        })
    }

    /// Atomically swaps in a new `Config` (hot reload for new connections; existing flows untouched).
    pub fn apply_config(&self, cfg: &Config) -> Result<(), ConfigError> {
        let compiled = CompiledRules::compile(cfg)?;
        self.compiled.store(Arc::new(compiled));
        self.tracker.set_rules(&cfg.apps);
        self.warned_loop_pids.clear();
        Ok(())
    }

    /// Updates the set of PIDs listening on configured local proxy host:ports (Section 7 rule 1).
    pub fn set_local_proxy_pids(&self, pids: HashSet<u32>) {
        self.local_proxy_pids.store(Arc::new(pids));
    }

    pub fn tracker(&self) -> &Arc<ProcessTracker> {
        &self.tracker
    }
}

impl Decider for RuleEngine {
    fn decide(&self, conn: &NewConn) -> Decision {
        // 1. Loop guard (mandatory): Easy-Proxy's own PID is always Direct.
        if conn.pid == 0 || conn.pid == self.own_pid {
            return Decision::Direct;
        }

        // Check local proxy listener PIDs (Scenario S6).
        let proxy_pids = self.local_proxy_pids.load();
        if proxy_pids.contains(&conn.pid) {
            if let Some(proc_info) = self.tracker.lookup(conn.pid) {
                if proc_info.matched_app.is_some() && self.warned_loop_pids.insert(conn.pid) {
                    self.events.emit(Event::Warning(format!(
                        "Loop guard: process `{}` (PID {}) is listening on a configured local proxy port; keeping its traffic direct.",
                        proc_info.exe_path, conn.pid
                    )));
                }
            }
            return Decision::Direct;
        }

        let rules = self.compiled.load();

        // 2. Destination bypass checks (loopback, link-local, multicast, broadcast, LAN, bypass CIDRs).
        let dst_ip = conn.dst.ip();
        if is_always_direct_ip(dst_ip) {
            return Decision::Direct;
        }
        if !rules.proxy_lan && is_private_lan_ip(dst_ip) {
            return Decision::Direct;
        }
        for net in &rules.bypass_cidrs {
            if net.contains(&dst_ip) {
                return Decision::Direct;
            }
        }

        // 3 & 4. Lookup owning process in ProcessTracker (exact path or inherited ancestor).
        let Some(proc_info) = self.tracker.lookup(conn.pid) else {
            return Decision::Direct;
        };
        let Some(app_id) = proc_info.matched_app else {
            return Decision::Direct;
        };

        // 5 & 6. Apply target.
        let Some(&target) = rules.app_targets.get(&app_id) else {
            return Decision::Direct;
        };

        match target {
            Target::Direct => Decision::Direct,
            Target::Block => Decision::Block,
            Target::Proxy(proxy_id) => {
                if rules.proxy_ids.contains(&proxy_id) {
                    Decision::Proxy { proxy_id, app_id }
                } else if rules.fail_closed {
                    self.events.emit(Event::Warning(format!(
                        "App `{}` references missing proxy {proxy_id}; blocking (fail-closed).",
                        proc_info.exe_path
                    )));
                    Decision::Block
                } else {
                    Decision::Direct
                }
            }
        }
    }
}

fn is_always_direct_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_always_direct_v4(v4),
        IpAddr::V6(v6) => is_always_direct_v6(v6),
    }
}

fn is_always_direct_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

fn is_always_direct_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || ip.is_unicast_link_local()
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                // Carrier-grade NAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppEntry, Proxy, ProxyKind};
    use std::net::SocketAddr;

    fn mk_conn(pid: u32, dst: &str) -> NewConn {
        NewConn {
            pid,
            src: "192.168.1.50:55000".parse::<SocketAddr>().unwrap(),
            dst: dst.parse::<SocketAddr>().unwrap(),
        }
    }

    #[test]
    fn evaluates_rules_loop_guard_deleted_proxy_and_hot_reload() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let app_a = Uuid::new_v4();
        let app_b = Uuid::new_v4();

        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p1,
            name: "p1".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
        });
        cfg.proxies.push(Proxy {
            id: p2,
            name: "p2".into(),
            kind: ProxyKind::Http,
            host: "10.0.0.2".into(),
            port: 8080,
            username: None,
            credential_key: None,
        });
        cfg.apps.push(AppEntry {
            id: app_a,
            exe_path: r"C:\Apps\Ide.exe".into(),
            display_name: "IDE".into(),
            include_children: true,
            target: Target::Proxy(p1),
            canvas: None,
        });
        cfg.apps.push(AppEntry {
            id: app_b,
            exe_path: r"C:\Apps\Blocked.exe".into(),
            display_name: "Blocked".into(),
            include_children: false,
            target: Target::Block,
            canvas: None,
        });
        cfg.settings.bypass_cidrs = vec!["198.51.100.0/24".into()];

        let tracker = Arc::new(ProcessTracker::new());
        let events = EventSink::new(32);
        let mut rx = events.subscribe();

        let engine = RuleEngine::new(999, &cfg, Arc::clone(&tracker), events).unwrap();

        tracker.on_process_start(100, 10, None, r"\\?\C:/Apps/IDE.EXE");
        tracker.on_process_start(101, 20, Some(100), r"C:\Apps\go-child.exe");
        tracker.on_process_start(200, 30, None, r"C:\Apps\blocked.exe");
        tracker.on_process_start(300, 40, None, r"C:\Apps\chrome.exe");

        // Own PID -> Direct
        assert_eq!(
            engine.decide(&mk_conn(999, "1.1.1.1:443")),
            Decision::Direct
        );

        // Exact match -> Proxy(p1)
        assert_eq!(
            engine.decide(&mk_conn(100, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p1,
                app_id: app_a
            }
        );

        // Inherited child -> Proxy(p1)
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p1,
                app_id: app_a
            }
        );

        // Private LAN and bypass CIDR -> Direct
        assert_eq!(
            engine.decide(&mk_conn(100, "192.168.1.1:80")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(100, "198.51.100.42:443")),
            Decision::Direct
        );

        // Block app -> Block
        assert_eq!(engine.decide(&mk_conn(200, "1.1.1.1:443")), Decision::Block);

        // Unmatched app -> Direct
        assert_eq!(
            engine.decide(&mk_conn(300, "1.1.1.1:443")),
            Decision::Direct
        );

        // Loop guard: if child 101 is actually the local proxy listener -> Direct + warning!
        engine.set_local_proxy_pids([101].into_iter().collect());
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Direct
        );
        let ev = rx.try_recv().unwrap();
        assert!(matches!(ev, Event::Warning(msg) if msg.contains("Loop guard")));

        // Hot reload: switch app_a -> p2
        cfg.apps[0].target = Target::Proxy(p2);
        engine.apply_config(&cfg).unwrap();
        assert_eq!(
            engine.decide(&mk_conn(100, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p2,
                app_id: app_a
            }
        );

        // Deleted proxy (fail-closed) -> Block + warning
        cfg.proxies.retain(|p| p.id != p2);
        engine.apply_config(&cfg).unwrap();
        assert_eq!(engine.decide(&mk_conn(100, "1.1.1.1:443")), Decision::Block);
    }
}
