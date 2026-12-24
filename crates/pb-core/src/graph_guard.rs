//! Static routing graph analyzer for transitive cycle detection and loop-risk warnings.
//!
//! Unifies proxy chains (`Proxy -> Proxy`), DNS bootstrap dependencies
//! (`Proxy(hostname) -> DnsServer`), and DNS query egress (`DnsServer -> Proxy`)
//! into a single directed graph to reject hard cycles before the engine starts,
//! and flags softer hazards (such as binding to a virtual/TUN adapter or routing
//! an assigned DNS server to `Block`).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{Config, ConfigError, DnsKind, NetworkAdapterInfo, Proxy, Target};

/// Severity of a static routing graph finding.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GraphSeverity {
    Error,
    Warning,
}

/// Machine-readable identifier for a static routing graph issue.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GraphIssueCode {
    ProxyChainCycle,
    ProxyChainTooDeep,
    MissingUpstreamProxy,
    DnsBootstrapLoop,
    VirtualAdapterBound,
    DnsRoutedViaBlock,
    DnsDefaultBootstrapRisk,
}

/// Single diagnostic finding produced by [`analyze_routing_graph`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphIssue {
    pub severity: GraphSeverity,
    pub code: GraphIssueCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
}

/// Full report returned by [`analyze_routing_graph`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphReport {
    pub issues: Vec<GraphIssue>,
}

impl GraphReport {
    pub fn has_errors(&self) -> bool {
        self.issues
            .iter()
            .any(|i| i.severity == GraphSeverity::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &GraphIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == GraphSeverity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &GraphIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == GraphSeverity::Warning)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Node {
    Proxy(Uuid),
    Dns(Uuid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Done,
}

/// Returns `true` if `host` parses as a raw IPv4/IPv6 literal (needs no DNS resolution).
pub fn is_ip_literal(host: &str) -> bool {
    let clean = host.trim().trim_matches(['[', ']']);
    clean.parse::<IpAddr>().is_ok()
}

/// Returns `true` if `adapter` looks like a virtual/TUN/VPN interface whose own traffic
/// may route back through the host default gateway or Easy-Proxy.
pub fn is_likely_tun_adapter(adapter: &NetworkAdapterInfo) -> bool {
    if adapter.is_virtual {
        return true;
    }
    let haystack = format!(
        "{} {}",
        adapter.name.to_ascii_lowercase(),
        adapter.description.to_ascii_lowercase()
    );
    const KEYWORDS: &[&str] = &[
        "wintun",
        "wireguard",
        "tap-windows",
        "tun ",
        " tun",
        "openvpn",
        "tailscale",
        "zerotier",
        "hiddify",
        "mihomo",
        "clash",
        "sing-box",
        "singbox",
        "v2ray",
        "warp",
    ];
    KEYWORDS.iter().any(|kw| haystack.contains(kw))
}

/// Checks for any hard cycles in the unified Proxy/DNS dependency graph.
///
/// Called from [`Config::validate`] to guarantee no direct or transitive
/// `Proxy <-> Proxy` or `Proxy <-> DNS` bootstrap cycles can ever be persisted or loaded.
pub fn validate_no_cycles(cfg: &Config) -> Result<(), ConfigError> {
    // 1. Validate proxy chain integrity (self-loops, multi-hop cycles, max depth, missing hops).
    for proxy in &cfg.proxies {
        cfg.resolve_proxy_chain(proxy.id)?;
    }

    // 2. Detect transitive cycles across `Proxy(hostname) -> Dns` and `Dns -> Proxy -> upstream`.
    let proxy_map: HashMap<Uuid, &Proxy> = cfg.proxies.iter().map(|p| (p.id, p)).collect();
    let dns_set: HashSet<Uuid> = cfg.dns_servers.iter().map(|d| d.id).collect();
    let mut adj: HashMap<Node, Vec<Node>> = HashMap::new();

    for proxy in &cfg.proxies {
        let edges = adj.entry(Node::Proxy(proxy.id)).or_default();
        if let Some(up) = proxy.upstream_proxy_id {
            if proxy_map.contains_key(&up) {
                edges.push(Node::Proxy(up));
            }
        }
        if !is_ip_literal(&proxy.host) {
            if let Some(dns_id) = proxy.dns_server_id {
                if dns_set.contains(&dns_id) {
                    edges.push(Node::Dns(dns_id));
                }
            }
        }
    }

    for dns in &cfg.dns_servers {
        if let Target::Proxy(proxy_id) = dns.route_via {
            if proxy_map.contains_key(&proxy_id) {
                adj.entry(Node::Dns(dns.id))
                    .or_default()
                    .push(Node::Proxy(proxy_id));
            }
        }
    }

    let mut state: HashMap<Node, VisitState> = HashMap::new();
    let mut stack: Vec<Node> = Vec::new();

    for dns in &cfg.dns_servers {
        let start = Node::Dns(dns.id);
        if !state.contains_key(&start) {
            if let Some((dns_id, proxy_id)) =
                dfs_find_dns_cycle(start, &adj, &mut state, &mut stack)
            {
                return Err(ConfigError::DnsBootstrapLoop { dns_id, proxy_id });
            }
        }
    }

    for proxy in &cfg.proxies {
        let start = Node::Proxy(proxy.id);
        if !state.contains_key(&start) {
            if let Some((dns_id, proxy_id)) =
                dfs_find_dns_cycle(start, &adj, &mut state, &mut stack)
            {
                return Err(ConfigError::DnsBootstrapLoop { dns_id, proxy_id });
            }
        }
    }

    Ok(())
}

fn dfs_find_dns_cycle(
    node: Node,
    adj: &HashMap<Node, Vec<Node>>,
    state: &mut HashMap<Node, VisitState>,
    stack: &mut Vec<Node>,
) -> Option<(Uuid, Uuid)> {
    state.insert(node, VisitState::Visiting);
    stack.push(node);

    if let Some(neighbors) = adj.get(&node) {
        for &next in neighbors {
            match state.get(&next).copied() {
                Some(VisitState::Visiting) => {
                    // Locate the cycle slice and extract a (Dns, Proxy) edge that closes it.
                    let start_idx = stack.iter().position(|n| *n == next).unwrap_or(0);
                    let cycle = &stack[start_idx..];
                    let mut dns_id = None;
                    let mut proxy_id = None;
                    for (idx, &cur) in cycle.iter().enumerate() {
                        let nxt = cycle[(idx + 1) % cycle.len()];
                        if let (Node::Dns(d), Node::Proxy(p)) = (cur, nxt) {
                            dns_id = Some(d);
                            proxy_id = Some(p);
                            break;
                        }
                    }
                    if let (Some(d), Some(p)) = (dns_id, proxy_id) {
                        return Some((d, p));
                    }
                }
                None => {
                    if let Some(found) = dfs_find_dns_cycle(next, adj, state, stack) {
                        return Some(found);
                    }
                }
                Some(VisitState::Done) => {}
            }
        }
    }

    stack.pop();
    state.insert(node, VisitState::Done);
    None
}

/// Runs non-destructive static checks across proxies, chains, DNS servers, and adapters,
/// returning both hard cycle errors and softer loop-risk warnings.
pub fn analyze_routing_graph(cfg: &Config, adapters: &[NetworkAdapterInfo]) -> GraphReport {
    let mut issues = Vec::new();
    let adapter_map: HashMap<&str, &NetworkAdapterInfo> =
        adapters.iter().map(|a| (a.id.as_str(), a)).collect();

    // 1. Proxy chain checks.
    for proxy in &cfg.proxies {
        if let Err(err) = cfg.resolve_proxy_chain(proxy.id) {
            let code = match err {
                ConfigError::ProxyChainCycle { .. } => GraphIssueCode::ProxyChainCycle,
                ConfigError::ProxyChainTooDeep { .. } => GraphIssueCode::ProxyChainTooDeep,
                ConfigError::MissingUpstreamProxy { .. } => GraphIssueCode::MissingUpstreamProxy,
                _ => GraphIssueCode::ProxyChainCycle,
            };
            issues.push(GraphIssue {
                severity: GraphSeverity::Error,
                code,
                message: err.to_string(),
                path: vec![format!("proxy:{}", proxy.name)],
            });
        }
    }

    // 2. Transitive Proxy <-> DNS bootstrap cycle check.
    if let Err(ConfigError::DnsBootstrapLoop { dns_id, proxy_id }) = validate_no_cycles(cfg) {
        let already_reported_chain = issues.iter().any(|i| {
            matches!(
                i.code,
                GraphIssueCode::ProxyChainCycle
                    | GraphIssueCode::ProxyChainTooDeep
                    | GraphIssueCode::MissingUpstreamProxy
            )
        });
        if !already_reported_chain {
            let dns_name = cfg
                .dns_servers
                .iter()
                .find(|d| d.id == dns_id)
                .map(|d| d.name.as_str())
                .unwrap_or("unknown-dns");
            let proxy_name = cfg
                .proxies
                .iter()
                .find(|p| p.id == proxy_id)
                .map(|p| p.name.as_str())
                .unwrap_or("unknown-proxy");
            issues.push(GraphIssue {
                severity: GraphSeverity::Error,
                code: GraphIssueCode::DnsBootstrapLoop,
                message: format!(
                    "Transitive DNS bootstrap loop between DNS `{dns_name}` and proxy `{proxy_name}`."
                ),
                path: vec![format!("dns:{dns_name}"), format!("proxy:{proxy_name}")],
            });
        }
    }

    // 3. Soft warning: proxy or default rule bound to a virtual/TUN adapter.
    for proxy in &cfg.proxies {
        if let Some(ref adapter_id) = proxy.adapter_id {
            if let Some(info) = adapter_map.get(adapter_id.as_str()) {
                if is_likely_tun_adapter(info) {
                    issues.push(GraphIssue {
                        severity: GraphSeverity::Warning,
                        code: GraphIssueCode::VirtualAdapterBound,
                        message: format!(
                            "Proxy `{}` is bound to virtual/TUN adapter `{}`. Ensure that adapter's core does not route back through Easy-Proxy.",
                            proxy.name, info.name
                        ),
                        path: vec![format!("proxy:{}", proxy.name), format!("adapter:{}", info.name)],
                    });
                }
            }
        }
    }
    if let Target::Adapter(ref adapter_id) = cfg.settings.default_target {
        if let Some(info) = adapter_map.get(adapter_id.as_str()) {
            if is_likely_tun_adapter(info) {
                issues.push(GraphIssue {
                    severity: GraphSeverity::Warning,
                    code: GraphIssueCode::VirtualAdapterBound,
                    message: format!(
                        "Default route is bound to virtual/TUN adapter `{}`. This may cause loops if that VPN/TUN client routes via the system default gateway.",
                        info.name
                    ),
                    path: vec!["default".into(), format!("adapter:{}", info.name)],
                });
            }
        }
    }

    // 4. Soft warning: DNS server routed via Block while referenced by any rule.
    let mut assigned_dns: HashSet<Uuid> = HashSet::new();
    if let Some(id) = cfg.settings.default_dns_id {
        assigned_dns.insert(id);
    }
    for id in cfg.adapter_dns.values() {
        assigned_dns.insert(*id);
    }
    for proxy in &cfg.proxies {
        if let Some(id) = proxy.dns_server_id {
            assigned_dns.insert(id);
        }
    }
    for app in &cfg.apps {
        if let Some(id) = app.dns_server_id {
            assigned_dns.insert(id);
        }
    }

    for dns in &cfg.dns_servers {
        if dns.route_via == Target::Block && assigned_dns.contains(&dns.id) {
            issues.push(GraphIssue {
                severity: GraphSeverity::Warning,
                code: GraphIssueCode::DnsRoutedViaBlock,
                message: format!(
                    "DNS server `{}` is assigned to active rules but routed via Block; all lookups using it will return REFUSED.",
                    dns.name
                ),
                path: vec![format!("dns:{}", dns.name), "block".into()],
            });
        }

        // 5. Soft warning: default_dns_id is DoH/DoT with hostname endpoint and routed through a proxy.
        if cfg.settings.default_dns_id == Some(dns.id)
            && matches!(dns.kind, DnsKind::Doh | DnsKind::Dot)
            && matches!(dns.route_via, Target::Proxy(_))
        {
            let host_part = dns
                .endpoint
                .trim()
                .strip_prefix("https://")
                .unwrap_or(dns.endpoint.trim())
                .split(['/', '?', '#', ':'])
                .next()
                .unwrap_or("");
            if !host_part.is_empty() && !is_ip_literal(host_part) {
                issues.push(GraphIssue {
                    severity: GraphSeverity::Warning,
                    code: GraphIssueCode::DnsDefaultBootstrapRisk,
                    message: format!(
                        "Default DNS `{}` uses hostname `{host_part}` while routed via a proxy. Prefer an IP literal endpoint or direct/adapter route to avoid bootstrap stalls.",
                        dns.name
                    ),
                    path: vec![format!("dns:{}", dns.name)],
                });
            }
        }
    }

    GraphReport { issues }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DnsServer, NetworkAdapterKind, ProxyKind};

    fn mk_proxy(
        id: Uuid,
        name: &str,
        host: &str,
        upstream: Option<Uuid>,
        dns: Option<Uuid>,
    ) -> Proxy {
        Proxy {
            id,
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: host.into(),
            port: 1080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: upstream,
            dns_server_id: dns,
        }
    }

    fn mk_dns(id: Uuid, name: &str, kind: DnsKind, endpoint: &str, route_via: Target) -> DnsServer {
        DnsServer {
            id,
            name: name.into(),
            kind,
            endpoint: endpoint.into(),
            port: None,
            tls_server_name: None,
            route_via,
        }
    }

    #[test]
    fn detects_transitive_dns_proxy_chain_bootstrap_loop() {
        let p_entry = Uuid::new_v4();
        let p_exit = Uuid::new_v4();
        let dns_id = Uuid::new_v4();

        // DNS1 -> Proxy A (IP) -> upstream Proxy B (hostname) -> DNS1
        let mut cfg = Config::default();
        cfg.proxies
            .push(mk_proxy(p_entry, "Entry", "127.0.0.1", Some(p_exit), None));
        cfg.proxies.push(mk_proxy(
            p_exit,
            "Exit",
            "exit.example.com",
            None,
            Some(dns_id),
        ));
        cfg.dns_servers.push(mk_dns(
            dns_id,
            "DNS1",
            DnsKind::Doh,
            "https://1.1.1.1/dns-query",
            Target::Proxy(p_entry),
        ));

        let err = validate_no_cycles(&cfg).unwrap_err();
        assert!(matches!(err, ConfigError::DnsBootstrapLoop { .. }));

        let report = analyze_routing_graph(&cfg, &[]);
        assert!(report.has_errors());
        assert!(report
            .errors()
            .any(|i| i.code == GraphIssueCode::DnsBootstrapLoop));
    }

    #[test]
    fn detects_two_dns_two_proxy_indirect_cycle() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let d1 = Uuid::new_v4();
        let d2 = Uuid::new_v4();

        // D1 -> P1(host) -> D2 -> P2(host) -> D1
        let mut cfg = Config::default();
        cfg.proxies
            .push(mk_proxy(p1, "P1", "p1.example.com", None, Some(d2)));
        cfg.proxies
            .push(mk_proxy(p2, "P2", "p2.example.com", None, Some(d1)));
        cfg.dns_servers
            .push(mk_dns(d1, "D1", DnsKind::Udp, "1.1.1.1", Target::Proxy(p1)));
        cfg.dns_servers
            .push(mk_dns(d2, "D2", DnsKind::Udp, "8.8.8.8", Target::Proxy(p2)));

        assert!(matches!(
            validate_no_cycles(&cfg),
            Err(ConfigError::DnsBootstrapLoop { .. })
        ));
    }

    #[test]
    fn allows_non_cyclic_dns_bootstrap_via_ip_proxy() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let d1 = Uuid::new_v4();
        let d2 = Uuid::new_v4();

        // D1 -> P1(host) -> D2 -> P2(IP literal) [NO CYCLE]
        let mut cfg = Config::default();
        cfg.proxies
            .push(mk_proxy(p1, "P1", "p1.example.com", None, Some(d2)));
        cfg.proxies
            .push(mk_proxy(p2, "P2", "203.0.113.10", None, Some(d1)));
        cfg.dns_servers
            .push(mk_dns(d1, "D1", DnsKind::Udp, "1.1.1.1", Target::Proxy(p1)));
        cfg.dns_servers
            .push(mk_dns(d2, "D2", DnsKind::Udp, "8.8.8.8", Target::Proxy(p2)));

        assert!(validate_no_cycles(&cfg).is_ok());
        assert!(!analyze_routing_graph(&cfg, &[]).has_errors());
    }

    #[test]
    fn warns_on_virtual_tun_adapter_and_blocked_dns() {
        let p1 = Uuid::new_v4();
        let d1 = Uuid::new_v4();

        let mut cfg = Config::default();
        let mut proxy = mk_proxy(p1, "Exit", "203.0.113.1", None, None);
        proxy.adapter_id = Some("{TUN-1}".into());
        cfg.proxies.push(proxy);
        cfg.dns_servers.push(mk_dns(
            d1,
            "DeadDNS",
            DnsKind::Udp,
            "9.9.9.9",
            Target::Block,
        ));
        cfg.settings.default_dns_id = Some(d1);

        let tun = NetworkAdapterInfo {
            id: "{TUN-1}".into(),
            name: "Hiddify Tunnel".into(),
            description: "Wintun Userspace Tunnel".into(),
            kind: NetworkAdapterKind::Virtual,
            is_up: true,
            is_virtual: true,
            if_index_v4: Some(12),
            if_index_v6: None,
            ipv4_addrs: vec!["172.19.0.1".into()],
            ipv6_addrs: Vec::new(),
            gateways: Vec::new(),
        };

        let report = analyze_routing_graph(&cfg, &[tun]);
        assert!(!report.has_errors());
        assert!(report
            .warnings()
            .any(|i| i.code == GraphIssueCode::VirtualAdapterBound));
        assert!(report
            .warnings()
            .any(|i| i.code == GraphIssueCode::DnsRoutedViaBlock));
    }
}
