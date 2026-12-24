//! Lock-free decision engine implementing Section 7 evaluation order.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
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
    child_targets: HashMap<(Uuid, Uuid), Target>,
    default_target: Target,
    proxy_lan: bool,
    bypass_cidrs: Vec<IpNet>,
    fail_closed: bool,
}

impl CompiledRules {
    fn compile(cfg: &Config) -> Result<Self, ConfigError> {
        cfg.validate()?;
        let proxy_ids = cfg.proxies.iter().map(|p| p.id).collect();
        let app_targets = cfg.apps.iter().map(|a| (a.id, a.target.clone())).collect();
        let mut child_targets = HashMap::new();
        for app in &cfg.apps {
            for rule in &app.child_rules {
                child_targets.insert((app.id, rule.id), rule.target.clone());
            }
        }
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
            child_targets,
            default_target: cfg.settings.default_target.clone(),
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
    /// PIDs listening on configured local proxy ports, mapped to an optional outbound `adapter_id` (loop guard, S6).
    local_proxy_pids: ArcSwap<HashMap<u32, Option<String>>>,
    /// Tracks PIDs for which we already emitted a loop-guard warning to avoid log spam.
    warned_loop_pids: DashSet<u32>,
    /// Ensures a missing proxy in `default_target` emits at most one warning per config reload.
    warned_missing_default: AtomicBool,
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
            local_proxy_pids: ArcSwap::from_pointee(HashMap::new()),
            warned_loop_pids: DashSet::new(),
            warned_missing_default: AtomicBool::new(false),
        })
    }

    /// Atomically swaps in a new `Config` (hot reload for new connections; existing flows untouched).
    pub fn apply_config(&self, cfg: &Config) -> Result<(), ConfigError> {
        let compiled = CompiledRules::compile(cfg)?;
        self.compiled.store(Arc::new(compiled));
        self.tracker.set_rules(&cfg.apps);
        self.warned_loop_pids.clear();
        self.warned_missing_default.store(false, Ordering::Release);
        Ok(())
    }

    /// Updates local proxy listener PIDs and optional per-PID outbound network adapter bindings (Section 7 rule 1).
    pub fn set_local_proxy_bindings(&self, bindings: HashMap<u32, Option<String>>) {
        self.local_proxy_pids.store(Arc::new(bindings));
    }

    /// Updates the set of PIDs listening on configured local proxy host:ports without adapter bindings.
    pub fn set_local_proxy_pids(&self, pids: HashSet<u32>) {
        self.set_local_proxy_bindings(pids.into_iter().map(|pid| (pid, None)).collect());
    }

    pub fn tracker(&self) -> &Arc<ProcessTracker> {
        &self.tracker
    }
}

impl Decider for RuleEngine {
    fn decide(&self, conn: &NewConn) -> Decision {
        // 1. Loop guard (mandatory): Easy-Proxy's own PID and kernel pseudo-PIDs are always Direct.
        if conn.pid == 0 || conn.pid == self.own_pid {
            return Decision::Direct;
        }
        #[cfg(windows)]
        if conn.pid == 4 {
            return Decision::Direct;
        }

        let rules = self.compiled.load();

        // Check local proxy listener PIDs (Scenario S6).
        // Never proxy a local listener back through itself; if its local proxy has an outbound
        // adapter binding, force its outbound non-bypassed TCP connections through that adapter.
        let proxy_pids = self.local_proxy_pids.load();
        if let Some(bound_adapter) = proxy_pids.get(&conn.pid) {
            if let Some(adapter_id) = bound_adapter
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let dst_ip = conn.dst.ip();
                if is_always_direct_ip(dst_ip)
                    || (!rules.proxy_lan && is_private_lan_ip(dst_ip))
                    || rules.bypass_cidrs.iter().any(|net| net.contains(&dst_ip))
                {
                    return Decision::Direct;
                }
                return Decision::Adapter {
                    adapter_id: adapter_id.to_string(),
                    app_id: None,
                };
            }

            if let Some((Some(id), child_rule_id)) = self.tracker.lookup_match(conn.pid) {
                let explicitly_non_direct = child_rule_id
                    .and_then(|rid| rules.child_targets.get(&(id, rid)))
                    .or_else(|| rules.app_targets.get(&id))
                    .is_some_and(|t| !matches!(t, Target::Direct));
                if explicitly_non_direct && self.warned_loop_pids.insert(conn.pid) {
                    let exe = self
                        .tracker
                        .lookup(conn.pid)
                        .map(|p| p.exe_path)
                        .unwrap_or_else(|| format!("pid:{}", conn.pid));
                    self.events.emit(Event::Warning(format!(
                        "Loop guard: process `{exe}` (PID {}) is listening on a configured local proxy port; keeping its traffic direct.",
                        conn.pid
                    )));
                }
            }
            return Decision::Direct;
        }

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
        // Explicit per-app and per-child rules take precedence (including explicit Direct);
        // unmatched processes follow `default_target`.
        let matched = self
            .tracker
            .lookup_match(conn.pid)
            .and_then(|(app_id, child_rule_id)| app_id.map(|id| (id, child_rule_id)));

        let (target, app_id) = match matched {
            Some((id, child_rule_id)) => {
                let t = child_rule_id
                    .and_then(|rid| rules.child_targets.get(&(id, rid)))
                    .or_else(|| rules.app_targets.get(&id))
                    .cloned()
                    .unwrap_or_else(|| rules.default_target.clone());
                (t, Some(id))
            }
            None => (rules.default_target.clone(), None),
        };

        // 5 & 6. Apply resolved target.
        match target {
            Target::Direct => Decision::Direct,
            Target::Block => Decision::Block,
            Target::Adapter(adapter_id) => {
                let trimmed = adapter_id.trim();
                if trimmed.is_empty() {
                    Decision::Direct
                } else {
                    Decision::Adapter {
                        adapter_id: trimmed.to_string(),
                        app_id,
                    }
                }
            }
            Target::Proxy(proxy_id) => {
                if rules.proxy_ids.contains(&proxy_id) {
                    Decision::Proxy { proxy_id, app_id }
                } else if rules.fail_closed {
                    if app_id.is_some() {
                        let exe = self
                            .tracker
                            .lookup(conn.pid)
                            .map(|p| p.exe_path)
                            .unwrap_or_else(|| format!("pid:{}", conn.pid));
                        self.events.emit(Event::Warning(format!(
                            "App `{exe}` references missing proxy {proxy_id}; blocking (fail-closed)."
                        )));
                    } else if !self.warned_missing_default.swap(true, Ordering::AcqRel) {
                        self.events.emit(Event::Warning(format!(
                            "Default rule references missing proxy {proxy_id}; blocking unmatched processes (fail-closed)."
                        )));
                    }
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
    use crate::config::{AppEntry, ChildRule, Proxy, ProxyKind};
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
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: p2,
            name: "p2".into(),
            kind: ProxyKind::Http,
            host: "10.0.0.2".into(),
            port: 8080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_a,
            exe_path: r"C:\Apps\Ide.exe".into(),
            display_name: "IDE".into(),
            include_children: true,
            target: Target::Proxy(p1),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_b,
            exe_path: r"C:\Apps\Blocked.exe".into(),
            display_name: "Blocked".into(),
            include_children: false,
            target: Target::Block,
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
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
                app_id: Some(app_a)
            }
        );

        // Inherited child -> Proxy(p1)
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p1,
                app_id: Some(app_a)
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
                app_id: Some(app_a)
            }
        );

        // Deleted proxy (fail-closed) -> Block + warning
        cfg.proxies.retain(|p| p.id != p2);
        engine.apply_config(&cfg).unwrap();
        assert_eq!(engine.decide(&mk_conn(100, "1.1.1.1:443")), Decision::Block);
    }

    #[test]
    fn default_target_applies_to_unmatched_and_respects_overrides_and_loop_guard() {
        let p_default = Uuid::new_v4();
        let p_override = Uuid::new_v4();
        let app_direct = Uuid::new_v4();
        let app_proxy2 = Uuid::new_v4();
        let app_block = Uuid::new_v4();

        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p_default,
            name: "default-proxy".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: p_override,
            name: "override-proxy".into(),
            kind: ProxyKind::Http,
            host: "10.0.0.2".into(),
            port: 8080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.settings.default_target = Target::Proxy(p_default);

        cfg.apps.push(AppEntry {
            id: app_direct,
            exe_path: r"C:\Apps\Chrome.exe".into(),
            display_name: "Chrome".into(),
            include_children: true,
            target: Target::Direct,
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_proxy2,
            exe_path: r"C:\Apps\Telegram.exe".into(),
            display_name: "Telegram".into(),
            include_children: false,
            target: Target::Proxy(p_override),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_block,
            exe_path: r"C:\Apps\Telemetry.exe".into(),
            display_name: "Telemetry".into(),
            include_children: false,
            target: Target::Block,
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        let tracker = Arc::new(ProcessTracker::new());
        let events = EventSink::new(32);
        let mut rx = events.subscribe();

        let engine = RuleEngine::new(999, &cfg, Arc::clone(&tracker), events).unwrap();

        tracker.on_process_start(100, 10, None, r"C:\Apps\Chrome.exe");
        tracker.on_process_start(101, 20, Some(100), r"C:\Apps\ChromeChild.exe");
        tracker.on_process_start(200, 30, None, r"C:\Apps\Telegram.exe");
        tracker.on_process_start(300, 40, None, r"C:\Apps\Telemetry.exe");
        tracker.on_process_start(400, 50, None, r"C:\Apps\Curl.exe");
        tracker.on_process_start(500, 60, None, r"C:\Apps\xray.exe");

        // Unmatched process & unknown PID follow default Proxy without an app_id
        assert_eq!(
            engine.decide(&mk_conn(400, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_default,
                app_id: None
            }
        );
        assert_eq!(
            engine.decide(&mk_conn(777, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_default,
                app_id: None
            }
        );

        // Explicit Direct rule (+ inherited child) overrides global default Proxy
        assert_eq!(
            engine.decide(&mk_conn(100, "1.1.1.1:443")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Direct
        );

        // Explicit Proxy and Block overrides take precedence over global default Proxy
        assert_eq!(
            engine.decide(&mk_conn(200, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_override,
                app_id: Some(app_proxy2)
            }
        );
        assert_eq!(engine.decide(&mk_conn(300, "1.1.1.1:443")), Decision::Block);

        // Mandatory bypasses still stay Direct even under default Proxy
        assert_eq!(
            engine.decide(&mk_conn(999, "1.1.1.1:443")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(400, "192.168.1.1:80")),
            Decision::Direct
        );

        // Local proxy listener PID is kept Direct silently (no warning banner spam)
        engine.set_local_proxy_pids([500].into_iter().collect());
        assert_eq!(
            engine.decide(&mk_conn(500, "1.1.1.1:443")),
            Decision::Direct
        );
        assert!(rx.try_recv().is_err());

        // Hot-reload default_target -> Block (strict allow-list mode)
        cfg.settings.default_target = Target::Block;
        engine.apply_config(&cfg).unwrap();
        assert_eq!(engine.decide(&mk_conn(400, "1.1.1.1:443")), Decision::Block);
        assert_eq!(
            engine.decide(&mk_conn(100, "1.1.1.1:443")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(200, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_override,
                app_id: Some(app_proxy2)
            }
        );

        // Missing default proxy + fail_closed -> Block with a single warning per apply_config
        cfg.settings.default_target = Target::Proxy(Uuid::new_v4());
        engine.apply_config(&cfg).unwrap();
        assert_eq!(engine.decide(&mk_conn(400, "1.1.1.1:443")), Decision::Block);
        assert_eq!(engine.decide(&mk_conn(400, "8.8.8.8:443")), Decision::Block);
        let warn_ev = rx.try_recv().unwrap();
        assert!(
            matches!(warn_ev, Event::Warning(msg) if msg.contains("Default rule references missing proxy"))
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn per_parent_child_override_grandchild_inheritance_and_hot_reload() {
        let p_global = Uuid::new_v4();
        let p_alt = Uuid::new_v4();
        let codex_id = Uuid::new_v4();
        let py_rule_id = Uuid::new_v4();
        let ssh_rule_id = Uuid::new_v4();

        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p_global,
            name: "global-proxy".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: p_alt,
            name: "alt-proxy".into(),
            kind: ProxyKind::Http,
            host: "10.0.0.2".into(),
            port: 8080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.settings.default_target = Target::Proxy(p_global);
        cfg.settings.bypass_cidrs = vec!["198.51.100.0/24".into()];

        cfg.apps.push(AppEntry {
            id: codex_id,
            exe_path: r"C:\Apps\codex.exe".into(),
            display_name: "Codex".into(),
            include_children: true,
            target: Target::Proxy(p_global),
            canvas: None,
            child_rules: vec![
                ChildRule {
                    id: py_rule_id,
                    exe_path: r"C:\Python312\python.exe".into(),
                    display_name: "Python".into(),
                    target: Target::Direct,
                },
                ChildRule {
                    id: ssh_rule_id,
                    exe_path: "ssh.exe".into(),
                    display_name: "SSH".into(),
                    target: Target::Proxy(p_alt),
                },
            ],
            dns_server_id: None,
        });

        let tracker = Arc::new(ProcessTracker::new());
        let events = EventSink::new(32);
        let engine = RuleEngine::new(999, &cfg, Arc::clone(&tracker), events).unwrap();

        // codex.exe -> python.exe (Direct) -> pip.exe (inherits Direct)
        tracker.on_process_start(100, 10, None, r"C:\Apps\codex.exe");
        tracker.on_process_start(101, 20, Some(100), r"C:\Python312\python.exe");
        tracker.on_process_start(102, 30, Some(101), r"C:\Python312\Scripts\pip.exe");
        tracker.on_process_start(103, 40, Some(100), r"C:\Windows\System32\OpenSSH\ssh.exe");
        // Standalone python.exe outside codex.exe follows global default_target -> Proxy(p_global)
        tracker.on_process_start(200, 50, None, r"C:\Python312\python.exe");

        assert_eq!(
            engine.decide(&mk_conn(100, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_global,
                app_id: Some(codex_id),
            }
        );
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(102, "1.1.1.1:443")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(103, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_alt,
                app_id: Some(codex_id),
            }
        );
        assert_eq!(
            engine.decide(&mk_conn(200, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_global,
                app_id: None,
            }
        );

        // Mandatory bypasses remain Direct even for Proxy-overridden child ssh.exe
        assert_eq!(
            engine.decide(&mk_conn(103, "192.168.1.10:22")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(103, "198.51.100.7:22")),
            Decision::Direct
        );
        engine.set_local_proxy_pids([103].into_iter().collect());
        assert_eq!(
            engine.decide(&mk_conn(103, "1.1.1.1:443")),
            Decision::Direct
        );
        engine.set_local_proxy_pids(HashSet::new());

        // Hot-reload: switch python.exe ChildRule to Block -> python & pip both become Block immediately
        cfg.apps[0].child_rules[0].target = Target::Block;
        engine.apply_config(&cfg).unwrap();
        assert_eq!(engine.decide(&mk_conn(101, "1.1.1.1:443")), Decision::Block);
        assert_eq!(engine.decide(&mk_conn(102, "1.1.1.1:443")), Decision::Block);

        // Hot-reload: add a new ChildRule for pip.exe -> Direct, overriding inherited python Block
        let pip_rule_id = Uuid::new_v4();
        cfg.apps[0].child_rules.push(ChildRule {
            id: pip_rule_id,
            exe_path: r"C:\Python312\Scripts\pip.exe".into(),
            display_name: "Pip".into(),
            target: Target::Direct,
        });
        engine.apply_config(&cfg).unwrap();
        assert_eq!(engine.decide(&mk_conn(101, "1.1.1.1:443")), Decision::Block);
        assert_eq!(
            engine.decide(&mk_conn(102, "1.1.1.1:443")),
            Decision::Direct
        );

        // Hot-reload: remove python.exe ChildRule -> python falls back to codex Proxy(p_global) while pip stays Direct
        cfg.apps[0].child_rules.retain(|r| r.id != py_rule_id);
        engine.apply_config(&cfg).unwrap();
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Proxy {
                proxy_id: p_global,
                app_id: Some(codex_id),
            }
        );
        assert_eq!(
            engine.decide(&mk_conn(102, "1.1.1.1:443")),
            Decision::Direct
        );
    }

    #[test]
    fn adapter_targets_and_loopback_proxy_adapter_binding_work() {
        let wifi_id = "{WIFI-ADAPTER}".to_string();
        let lan_id = "{LAN-ADAPTER}".to_string();
        let app_id = Uuid::new_v4();
        let child_rule_id = Uuid::new_v4();

        let mut cfg = Config::default();
        cfg.settings.default_target = Target::Adapter(wifi_id.clone());
        cfg.apps.push(AppEntry {
            id: app_id,
            exe_path: r"C:\Apps\Browser.exe".into(),
            display_name: "Browser".into(),
            include_children: true,
            target: Target::Adapter(lan_id.clone()),
            canvas: None,
            child_rules: vec![ChildRule {
                id: child_rule_id,
                exe_path: "updater.exe".into(),
                display_name: "Updater".into(),
                target: Target::Direct,
            }],
            dns_server_id: None,
        });

        let tracker = Arc::new(ProcessTracker::new());
        let events = EventSink::new(64);
        tracker.on_process_start(100, 10, None, r"C:\Apps\Browser.exe");
        tracker.on_process_start(101, 11, Some(100), r"C:\Apps\updater.exe");
        tracker.on_process_start(200, 12, None, r"C:\Apps\Other.exe");
        tracker.on_process_start(300, 13, None, r"C:\Apps\Hiddify.exe");

        let engine = RuleEngine::new(9999, &cfg, tracker, events).unwrap();
        let mk_conn = |pid: u32, dst: &str| NewConn {
            pid,
            src: "172.20.10.2:50000".parse().unwrap(),
            dst: dst.parse().unwrap(),
        };

        assert_eq!(
            engine.decide(&mk_conn(100, "1.1.1.1:443")),
            Decision::Adapter {
                adapter_id: lan_id,
                app_id: Some(app_id),
            }
        );
        assert_eq!(
            engine.decide(&mk_conn(101, "1.1.1.1:443")),
            Decision::Direct
        );
        assert_eq!(
            engine.decide(&mk_conn(200, "1.1.1.1:443")),
            Decision::Adapter {
                adapter_id: wifi_id.clone(),
                app_id: None,
            }
        );

        // Local proxy listener PID bound to Wi-Fi adapter routes its own outbound TCP via Wi-Fi
        // while keeping LAN/loopback IPs direct.
        engine.set_local_proxy_bindings([(300, Some(wifi_id.clone()))].into_iter().collect());
        assert_eq!(
            engine.decide(&mk_conn(300, "1.1.1.1:443")),
            Decision::Adapter {
                adapter_id: wifi_id,
                app_id: None,
            }
        );
        assert_eq!(
            engine.decide(&mk_conn(300, "192.168.1.1:80")),
            Decision::Direct
        );
    }
}
