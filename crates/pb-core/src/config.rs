//! Versioned JSON configuration model and atomic disk persistence.
//!
//! Passwords are NEVER stored in `config.json`; only `credential_key` references
//! into the OS credential store (Windows Credential Manager) are persisted.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const CONFIG_VERSION: u32 = 1;
/// Maximum number of proxy hops allowed in a single proxy chain (prevents runaway nesting).
pub const MAX_PROXY_CHAIN_HOPS: usize = 8;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file `{path}`: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write config file `{path}`: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("unsupported config version {found} (supported up to {CONFIG_VERSION})")]
    UnsupportedVersion { found: u32 },
    #[error("invalid CIDR in bypass_cidrs `{cidr}`: {reason}")]
    InvalidCidr { cidr: String, reason: String },
    #[error("proxy chain contains a cycle involving proxy {proxy_id}")]
    ProxyChainCycle { proxy_id: Uuid },
    #[error("proxy chain starting at {proxy_id} exceeds maximum depth ({max} hops)")]
    ProxyChainTooDeep { proxy_id: Uuid, max: usize },
    #[error("proxy {proxy_id} references missing upstream proxy {upstream_id}")]
    MissingUpstreamProxy { proxy_id: Uuid, upstream_id: Uuid },
    #[error("invalid DNS server `{name}`: {reason}")]
    InvalidDnsServer { name: String, reason: String },
    #[error("{context} references missing DNS server {dns_id}")]
    MissingDnsServer { context: String, dns_id: Uuid },
    #[error("DNS bootstrap loop: DNS server {dns_id} routes via proxy {proxy_id}, whose hostname relies on that same DNS server")]
    DnsBootstrapLoop { dns_id: Uuid, proxy_id: Uuid },
    #[error("invalid hotspot configuration: {0}")]
    InvalidHotspotConfig(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    pub version: u32,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<DnsServer>,
    /// Per-adapter DNS override (`adapter_guid -> DnsServer.id`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub adapter_dns: BTreeMap<String, Uuid>,
    #[serde(default)]
    pub hotspot: HotspotConfig,
    #[serde(default)]
    pub settings: Settings,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            proxies: Vec::new(),
            apps: Vec::new(),
            dns_servers: Vec::new(),
            adapter_dns: BTreeMap::new(),
            hotspot: HotspotConfig::default(),
            settings: Settings::default(),
        }
    }
}

/// Preferred Wi-Fi radio band for Windows Mobile Hotspot.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HotspotBand {
    #[default]
    Auto,
    Ghz24,
    Ghz5,
}

/// Handling policy for non-DNS, non-QUIC UDP traffic from Hotspot clients (Phase 3).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HotspotUdpPolicy {
    #[default]
    Block,
    Direct,
}

/// Persistent configuration for Windows Mobile Hotspot / Internet Connection Sharing (Phase 2 & 3).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotspotConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Windows network adapter GUID providing upstream internet to the hotspot (`Adapter -> Hotspot`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_adapter_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// Key in Windows Credential Manager for the WPA2 passphrase (never plaintext in `config.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_key: Option<String>,
    #[serde(default)]
    pub band: HotspotBand,
    /// Route applied to forwarded hotspot client TCP traffic in Phase 3.
    #[serde(default)]
    pub proxy_target: Target,
    /// Policy for non-DNS, non-QUIC UDP from hotspot clients in Phase 3.
    #[serde(default)]
    pub client_udp_policy: HotspotUdpPolicy,
    /// Optional DNS server assigned to hotspot clients (Phase 3/4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server_id: Option<Uuid>,
}

/// Live status snapshot reported by `EasyProxyService` for Windows Mobile Hotspot / ICS.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotspotStatus {
    pub supported: bool,
    pub active: bool,
    pub ssid: Option<String>,
    pub band: HotspotBand,
    pub adapter_id: Option<String>,
    pub adapter_name: Option<String>,
    pub subnet_cidr: Option<String>,
    pub client_count: u32,
    pub source_adapter_id: Option<String>,
    pub error: Option<String>,
}

/// Transport protocol for a user-defined DNS server.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsKind {
    Udp,
    Tcp,
    Doh,
    Dot,
}

impl DnsKind {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Doh => 443,
            Self::Dot => 853,
        }
    }
}

/// User-defined DNS server profile that can be routed via Direct, a Proxy/Chain, or an Adapter,
/// and assigned to Adapters, Proxies, Apps (with direct resolvers), or as the System/Default DNS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsServer {
    pub id: Uuid,
    pub name: String,
    pub kind: DnsKind,
    /// IP literal (for UDP/TCP/DoT) or full `https://` URL (for DoH).
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional TLS SNI hostname (for DoT when `endpoint` is an IP literal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// How queries to this DNS server exit the PC (`Direct`, `Proxy`/chain, `Adapter`, or `Block`).
    #[serde(default)]
    pub route_via: Target,
}

impl DnsServer {
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.kind.default_port())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAdapterKind {
    Ethernet,
    Wifi,
    Virtual,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkAdapterInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: NetworkAdapterKind,
    pub is_up: bool,
    pub is_virtual: bool,
    pub if_index_v4: Option<u32>,
    pub if_index_v6: Option<u32>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub gateways: Vec<String>,
}

impl NetworkAdapterInfo {
    /// Returns `true` when `ip` is a public/global unicast IPv6 address (`2000::/3`),
    /// excluding loopback, link-local (`fe80::/10`), and ULA (`fc00::/7`, e.g. VirtualBox NAT `fd17:...`).
    pub fn is_global_unicast_v6(ip: std::net::Ipv6Addr) -> bool {
        !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_unicast_link_local()
            && !ip.is_unique_local()
            && !ip.is_multicast()
            && (ip.segments()[0] & 0xe000) == 0x2000
    }

    /// Returns whether this adapter appears capable of routing an outbound IPv6 connection to `dst`.
    ///
    /// Used before locally accepting an IPv6 TCP SYN for `Target::Adapter`: if the bound adapter
    /// lacks a matching IPv6 scope (e.g. only link-local `fe80::` or NAT ULA `fd17::` for a public
    /// destination `2606:4700::`), rejecting the SYN with an immediate TCP `RST` lets Happy Eyeballs
    /// fall back to IPv4 instead of stalling on a locally established IPv6 socket.
    pub fn can_route_ipv6(&self, dst: std::net::Ipv6Addr) -> bool {
        if !self.is_up {
            return false;
        }
        let parsed: Vec<std::net::Ipv6Addr> = self
            .ipv6_addrs
            .iter()
            .filter_map(|s| s.parse::<std::net::Ipv6Addr>().ok())
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
            .collect();

        if dst.is_unicast_link_local() {
            return self.if_index_v6.is_some() || !parsed.is_empty();
        }
        if dst.is_unique_local() {
            return parsed.iter().any(|ip| !ip.is_unicast_link_local());
        }
        parsed.iter().copied().any(Self::is_global_unicast_v6)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    Socks5,
    Http,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proxy {
    pub id: Uuid,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Key into Windows Credential Manager. NEVER store the plaintext password in `config.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_key: Option<String>,
    /// Optional outbound Windows network adapter ID (GUID string) to bind this proxy's traffic to.
    /// Honored only on the first-dialed hop (a proxy with `upstream_proxy_id == None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    /// Optional upstream proxy ID to tunnel through before reaching this proxy (`A -> upstream -> target`
    /// means the PC dials `upstream` first, asks `upstream` to CONNECT to `A`, then asks `A` to CONNECT
    /// to `target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy_id: Option<Uuid>,
    /// Optional DNS server assigned to this proxy (used for bootstrap hostname lookup & proxy-scoped DNS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server_id: Option<Uuid>,
}

impl Proxy {
    /// Returns `true` if the proxy host points to loopback (e.g. local Xray/v2ray/Clash inbound).
    pub fn is_local_loopback(&self) -> bool {
        let h = self.host.trim().to_ascii_lowercase();
        if h == "localhost" || h == "::1" || h == "[::1]" {
            return true;
        }
        if let Ok(ip) = h.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            return ip.is_loopback();
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChildRule {
    pub id: Uuid,
    pub exe_path: String,
    pub display_name: String,
    #[serde(default)]
    pub target: Target,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppEntry {
    pub id: Uuid,
    pub exe_path: String,
    pub display_name: String,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default)]
    pub target: Target,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas: Option<(f32, f32)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_rules: Vec<ChildRule>,
    /// Optional DNS server assigned to direct `UDP/53` & `TCP/53` queries sent by this app.
    /// (Apps delegating lookups to Windows `Dnscache` / `svchost.exe` follow their adapter/default DNS.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(from = "TargetWire", into = "TargetWire")]
pub enum Target {
    #[default]
    Direct,
    Block,
    Proxy(Uuid),
    Adapter(String),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum TargetWire {
    Direct,
    Block,
    Proxy { proxy_id: Uuid },
    Adapter { adapter_id: String },
}

impl From<TargetWire> for Target {
    fn from(wire: TargetWire) -> Self {
        match wire {
            TargetWire::Direct => Self::Direct,
            TargetWire::Block => Self::Block,
            TargetWire::Proxy { proxy_id } => Self::Proxy(proxy_id),
            TargetWire::Adapter { adapter_id } => Self::Adapter(adapter_id),
        }
    }
}

impl From<Target> for TargetWire {
    fn from(target: Target) -> Self {
        match target {
            Target::Direct => Self::Direct,
            Target::Block => Self::Block,
            Target::Proxy(proxy_id) => Self::Proxy { proxy_id },
            Target::Adapter(adapter_id) => Self::Adapter { adapter_id },
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Policy {
    #[default]
    Redirect,
    Block,
    Direct,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DomainMode {
    #[default]
    Auto,
    IpOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub default_target: Target,
    #[serde(default)]
    pub proxy_lan: bool,
    #[serde(default)]
    pub bypass_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    pub block_quic_for_proxied: bool,
    #[serde(default)]
    pub ipv6_policy_for_proxied: Ipv6Policy,
    #[serde(default)]
    pub domain_mode: DomainMode,
    #[serde(default = "default_sniff_timeout_ms")]
    pub sniff_timeout_ms: u32,
    #[serde(default = "default_sniff_skip_ports")]
    pub sniff_skip_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default)]
    pub start_engine_on_launch: bool,
    #[serde(default)]
    pub autostart_with_windows: bool,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_test_url")]
    pub test_url: String,
    /// When `true`, closing the main window hides it to the system tray instead of exiting.
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    /// Seconds between background proxy health checks; `0` disables periodic checks.
    #[serde(default = "default_health_check_interval_secs")]
    pub health_check_interval_secs: u32,
    /// When `true`, Easy-Proxy silently checks GitHub Releases for updates after launch.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Optional fallback/default DNS server applied to unmatched direct DNS queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dns_id: Option<Uuid>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            default_target: Target::Direct,
            proxy_lan: false,
            bypass_cidrs: Vec::new(),
            block_quic_for_proxied: true,
            ipv6_policy_for_proxied: Ipv6Policy::Redirect,
            domain_mode: DomainMode::Auto,
            sniff_timeout_ms: default_sniff_timeout_ms(),
            sniff_skip_ports: default_sniff_skip_ports(),
            fail_closed: true,
            start_engine_on_launch: false,
            autostart_with_windows: false,
            language: default_language(),
            theme: default_theme(),
            test_url: default_test_url(),
            minimize_to_tray: true,
            health_check_interval_secs: default_health_check_interval_secs(),
            auto_check_updates: true,
            default_dns_id: None,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_sniff_timeout_ms() -> u32 {
    200
}

fn default_sniff_skip_ports() -> Vec<u16> {
    vec![21, 22, 23, 25, 110, 143, 587, 3306]
}

fn default_language() -> String {
    "system".to_string()
}

fn default_theme() -> String {
    "system".to_string()
}

fn default_test_url() -> String {
    "http://cp.cloudflare.com/generate_204".to_string()
}

fn default_health_check_interval_secs() -> u32 {
    60
}

impl Config {
    /// Returns the default OS-appropriate path (`%APPDATA%\Easy-Proxy\config\config.json` on Windows).
    pub fn default_path() -> Option<PathBuf> {
        ProjectDirs::from("", "", "Easy-Proxy").map(|d| d.config_dir().join("config.json"))
    }

    /// Resolves the proxy chain starting at `entry_id`, returning hops in **dial order**:
    /// `[first_dialed_from_pc (exit/root), ..., entry_proxy]`.
    ///
    /// Rejects missing proxies, cycles (`A -> A`, `A -> B -> A`, etc.), and chains deeper than
    /// [`MAX_PROXY_CHAIN_HOPS`].
    pub fn resolve_proxy_chain(&self, entry_id: Uuid) -> Result<Vec<&Proxy>, ConfigError> {
        let mut hops_entry_first: Vec<&Proxy> = Vec::new();
        let mut visited: Vec<Uuid> = Vec::new();
        let mut current_id = entry_id;

        loop {
            if visited.contains(&current_id) {
                return Err(ConfigError::ProxyChainCycle {
                    proxy_id: current_id,
                });
            }
            if hops_entry_first.len() >= MAX_PROXY_CHAIN_HOPS {
                return Err(ConfigError::ProxyChainTooDeep {
                    proxy_id: entry_id,
                    max: MAX_PROXY_CHAIN_HOPS,
                });
            }
            let Some(proxy) = self.proxies.iter().find(|p| p.id == current_id) else {
                let prev = visited.last().copied().unwrap_or(entry_id);
                return Err(ConfigError::MissingUpstreamProxy {
                    proxy_id: prev,
                    upstream_id: current_id,
                });
            };
            visited.push(current_id);
            hops_entry_first.push(proxy);

            match proxy.upstream_proxy_id {
                Some(next_id) => current_id = next_id,
                None => break,
            }
        }

        hops_entry_first.reverse();
        Ok(hops_entry_first)
    }

    /// Validates version, CIDR syntax, and proxy chain integrity.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version == 0 || self.version > CONFIG_VERSION {
            return Err(ConfigError::UnsupportedVersion {
                found: self.version,
            });
        }
        for cidr in &self.settings.bypass_cidrs {
            cidr.parse::<ipnet::IpNet>()
                .map_err(|e| ConfigError::InvalidCidr {
                    cidr: cidr.clone(),
                    reason: e.to_string(),
                })?;
        }
        // Validate proxy chains and transitive Proxy <-> DNS bootstrap cycles.
        crate::graph_guard::validate_no_cycles(self)?;

        // Validate DNS servers and references.
        let dns_ids: std::collections::HashSet<Uuid> =
            self.dns_servers.iter().map(|d| d.id).collect();
        for dns in &self.dns_servers {
            let trimmed_name = dns.name.trim();
            if trimmed_name.is_empty() || trimmed_name.len() > 120 {
                return Err(ConfigError::InvalidDnsServer {
                    name: dns.name.clone(),
                    reason: "name must be between 1 and 120 characters".into(),
                });
            }
            let ep = dns.endpoint.trim();
            if ep.is_empty() || ep.chars().any(char::is_whitespace) {
                return Err(ConfigError::InvalidDnsServer {
                    name: dns.name.clone(),
                    reason: "endpoint is required and cannot contain whitespace".into(),
                });
            }
            if dns.port == Some(0) {
                return Err(ConfigError::InvalidDnsServer {
                    name: dns.name.clone(),
                    reason: "port must be between 1 and 65535".into(),
                });
            }
            match dns.kind {
                DnsKind::Doh => {
                    let Some(rest) = ep.strip_prefix("https://") else {
                        return Err(ConfigError::InvalidDnsServer {
                            name: dns.name.clone(),
                            reason: "DoH endpoint must start with https://".into(),
                        });
                    };
                    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                    if authority.is_empty() {
                        return Err(ConfigError::InvalidDnsServer {
                            name: dns.name.clone(),
                            reason: "DoH URL must include a host".into(),
                        });
                    }
                }
                DnsKind::Udp | DnsKind::Tcp => {
                    if ep.trim_matches(['[', ']']).parse::<IpAddr>().is_err() {
                        return Err(ConfigError::InvalidDnsServer {
                            name: dns.name.clone(),
                            reason: "UDP/TCP DNS endpoint must be an IPv4 or IPv6 address".into(),
                        });
                    }
                }
                DnsKind::Dot => {
                    // Allow either IP literal or domain name for DoT.
                    if ep.contains("://") {
                        return Err(ConfigError::InvalidDnsServer {
                            name: dns.name.clone(),
                            reason: "DoT endpoint must be a host or IP without scheme".into(),
                        });
                    }
                }
            }
        }

        if let Some(default_dns) = self.settings.default_dns_id {
            if !dns_ids.contains(&default_dns) {
                return Err(ConfigError::MissingDnsServer {
                    context: "default_dns_id".into(),
                    dns_id: default_dns,
                });
            }
        }
        for proxy in &self.proxies {
            if let Some(dns_id) = proxy.dns_server_id {
                if !dns_ids.contains(&dns_id) {
                    return Err(ConfigError::MissingDnsServer {
                        context: format!("proxy `{}`", proxy.name),
                        dns_id,
                    });
                }
            }
        }
        for app in &self.apps {
            if let Some(dns_id) = app.dns_server_id {
                if !dns_ids.contains(&dns_id) {
                    return Err(ConfigError::MissingDnsServer {
                        context: format!("app `{}`", app.display_name),
                        dns_id,
                    });
                }
            }
        }
        for (adapter_id, dns_id) in &self.adapter_dns {
            if !dns_ids.contains(dns_id) {
                return Err(ConfigError::MissingDnsServer {
                    context: format!("adapter `{adapter_id}`"),
                    dns_id: *dns_id,
                });
            }
        }
        if let Some(ref ssid) = self.hotspot.ssid {
            let trimmed = ssid.trim();
            if trimmed.is_empty() || trimmed.len() > 32 {
                return Err(ConfigError::InvalidHotspotConfig(
                    "SSID must be between 1 and 32 bytes".into(),
                ));
            }
        }
        if let Some(dns_id) = self.hotspot.dns_server_id {
            if !dns_ids.contains(&dns_id) {
                return Err(ConfigError::MissingDnsServer {
                    context: "hotspot.dns_server_id".into(),
                    dns_id,
                });
            }
        }
        Ok(())
    }

    /// Loads and validates `Config` from disk.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: Self = serde_json::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Atomically saves `Config` via a temp file + rename, keeping a `.bak` backup of the previous file.
    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = path.with_extension("json.tmp");
        let bak_path = path.with_extension("json.bak");

        fs::write(&tmp_path, json.as_bytes()).map_err(|source| ConfigError::Write {
            path: tmp_path.clone(),
            source,
        })?;

        if path.exists() {
            let _ = fs::copy(path, &bak_path);
        }

        // On Windows `fs::rename` fails if the destination exists unless removed first or replaced.
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }

        fs::rename(&tmp_path, path).map_err(|source| ConfigError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Produces a sanitized copy suitable for export: every proxy's `credential_key`
    /// is stripped so the exported file contains no credential references (and, since
    /// passwords are never stored in `Config`, no passwords).
    pub fn export_sanitized(&self) -> Self {
        let mut copy = self.clone();
        copy.strip_credential_keys();
        copy
    }

    /// Alias of [`Config::export_sanitized`] kept for backwards compatibility.
    pub fn sanitized_for_export(&self) -> Self {
        self.export_sanitized()
    }

    /// Clears every proxy's `credential_key` in place (used on import, since imported
    /// keys would point at Credential Manager entries that do not exist on this machine).
    pub fn strip_credential_keys(&mut self) {
        for p in &mut self.proxies {
            p.credential_key = None;
        }
        self.hotspot.credential_key = None;
    }
}

/// Cleans an executable path while preserving original casing:
/// trims outer whitespace, removes `\\?\` prefix, and converts `/` to `\`.
pub fn clean_exe_path(path: &str) -> String {
    let trimmed = path.trim();
    let without_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    without_prefix.replace('/', "\\")
}

/// Normalizes an executable path for case-insensitive matching:
/// removes `\\?\` prefix, converts `/` to `\`, and lowercases ASCII characters.
pub fn normalize_exe_path(path: &str) -> String {
    clean_exe_path(path).to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_atomic_save() {
        let dir = std::env::temp_dir().join(format!("approute_cfg_test_{}", Uuid::new_v4()));
        let path = dir.join("config.json");

        let proxy_id = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: proxy_id,
            name: "Local v2ray".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: Some("alice".into()),
            credential_key: Some("approute:proxy:1".into()),
            adapter_id: Some("{D3DB9F36-DD5A-4602-9D3F-111111111111}".into()),
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: Uuid::new_v4(),
            exe_path: r"C:\Apps\Antigravity.exe".into(),
            display_name: "Antigravity".into(),
            include_children: true,
            target: Target::Proxy(proxy_id),
            canvas: Some((100.0, 200.0)),
            child_rules: vec![ChildRule {
                id: Uuid::new_v4(),
                exe_path: r"C:\Python312\python.exe".into(),
                display_name: "Python".into(),
                target: Target::Direct,
            }],
            dns_server_id: None,
        });

        cfg.save_atomic(&path).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(cfg, loaded);

        // Second save creates .bak
        cfg.settings.proxy_lan = true;
        cfg.save_atomic(&path).unwrap();
        assert!(path.with_extension("json.bak").exists());

        // Export strips credential keys
        let exported = cfg.sanitized_for_export();
        assert!(exported.proxies[0].credential_key.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_cidr_and_future_version() {
        let mut cfg = Config::default();
        cfg.settings.bypass_cidrs.push("not-a-cidr".into());
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidCidr { .. })
        ));

        let cfg2 = Config {
            version: 999,
            ..Default::default()
        };
        assert!(matches!(
            cfg2.validate(),
            Err(ConfigError::UnsupportedVersion { found: 999 })
        ));
    }

    #[test]
    fn new_settings_default_when_missing() {
        let json = r#"{"version":1,"settings":{"language":"fa"}}"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert!(cfg.settings.minimize_to_tray);
        assert_eq!(cfg.settings.health_check_interval_secs, 60);
        assert_eq!(cfg.settings.language, "fa");

        let json2 = r#"{"version":1}"#;
        let cfg2: Config = serde_json::from_str(json2).unwrap();
        assert_eq!(cfg2.settings, Settings::default());

        let json3 =
            r#"{"version":1,"settings":{"minimize_to_tray":false,"health_check_interval_secs":0}}"#;
        let cfg3: Config = serde_json::from_str(json3).unwrap();
        assert!(!cfg3.settings.minimize_to_tray);
        assert_eq!(cfg3.settings.health_check_interval_secs, 0);
    }

    #[test]
    fn export_sanitized_strips_all_credential_references() {
        let mut cfg = Config::default();
        for i in 0..3 {
            cfg.proxies.push(Proxy {
                id: Uuid::new_v4(),
                name: format!("p{i}"),
                kind: ProxyKind::Http,
                host: "proxy.example.com".into(),
                port: 8080,
                username: Some("bob".into()),
                credential_key: Some(format!("approute:proxy:secret-key-{i}")),
                adapter_id: Some(format!("{{ADAPTER-{i}}}")),
                upstream_proxy_id: None,
                dns_server_id: None,
            });
        }
        let exported = cfg.export_sanitized();
        assert!(exported.proxies.iter().all(|p| p.credential_key.is_none()));
        // Original untouched.
        assert!(cfg.proxies.iter().all(|p| p.credential_key.is_some()));
        // Usernames / adapter bindings preserved.
        assert_eq!(exported.proxies[0].username.as_deref(), Some("bob"));
        assert_eq!(
            exported.proxies[0].adapter_id.as_deref(),
            Some("{ADAPTER-0}")
        );
        assert_eq!(exported.proxies.len(), 3);

        let json = serde_json::to_string_pretty(&exported).unwrap();
        assert!(!json.contains("credential_key"));
        assert!(!json.contains("secret-key"));
        assert!(!json.to_ascii_lowercase().contains("password"));

        // Re-importing yields a valid config.
        let reimported: Config = serde_json::from_str(&json).unwrap();
        reimported.validate().unwrap();
        assert_eq!(reimported, exported);

        let mut stripped = cfg.clone();
        stripped.strip_credential_keys();
        assert_eq!(stripped, exported);
    }

    #[test]
    fn loopback_proxy_detection() {
        let mk = |host: &str| Proxy {
            id: Uuid::new_v4(),
            name: "p".into(),
            kind: ProxyKind::Socks5,
            host: host.into(),
            port: 1080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        };
        assert!(mk("127.0.0.1").is_local_loopback());
        assert!(mk("localhost").is_local_loopback());
        assert!(mk("::1").is_local_loopback());
        assert!(!mk("192.168.1.5").is_local_loopback());
        assert!(!mk("proxy.example.com").is_local_loopback());
    }

    #[test]
    fn target_and_proxy_adapter_json_backward_compatible() {
        let pid = Uuid::new_v4();
        assert_eq!(
            serde_json::to_value(Target::Direct).unwrap(),
            serde_json::json!({"type": "direct"})
        );
        assert_eq!(
            serde_json::to_value(Target::Block).unwrap(),
            serde_json::json!({"type": "block"})
        );
        assert_eq!(
            serde_json::to_value(Target::Proxy(pid)).unwrap(),
            serde_json::json!({"type": "proxy", "proxy_id": pid})
        );
        let adapter_target = Target::Adapter("{WIFI-123}".into());
        let encoded = serde_json::to_value(&adapter_target).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({"type": "adapter", "adapter_id": "{WIFI-123}"})
        );
        assert_eq!(
            serde_json::from_value::<Target>(encoded).unwrap(),
            adapter_target
        );

        let legacy_proxy_json = format!(
            r#"{{"id":"{pid}","name":"Old","kind":"socks5","host":"127.0.0.1","port":1080}}"#
        );
        let legacy_proxy: Proxy = serde_json::from_str(&legacy_proxy_json).unwrap();
        assert!(legacy_proxy.adapter_id.is_none());
    }

    #[test]
    fn adapter_can_route_ipv6_distinguishes_link_local_ula_and_global() {
        let public_dst: std::net::Ipv6Addr = "2606:4700::6810:84e5".parse().unwrap();
        let ula_dst: std::net::Ipv6Addr = "fd17:625c:f037:2::1".parse().unwrap();
        let ll_dst: std::net::Ipv6Addr = "fe80::1".parse().unwrap();

        let mk = |is_up: bool, addrs: &[&str]| NetworkAdapterInfo {
            id: "{NIC}".into(),
            name: "Ethernet".into(),
            description: "NIC".into(),
            kind: NetworkAdapterKind::Ethernet,
            is_up,
            is_virtual: false,
            if_index_v4: Some(1),
            if_index_v6: Some(1),
            ipv4_addrs: vec!["10.0.2.15".into()],
            ipv6_addrs: addrs.iter().map(|s| (*s).to_string()).collect(),
            gateways: vec![],
        };

        // Link-local only (typical Wi-Fi without IPv6) cannot reach public or ULA IPv6.
        let ll_only = mk(true, &["fe80::1234"]);
        assert!(!ll_only.can_route_ipv6(public_dst));
        assert!(!ll_only.can_route_ipv6(ula_dst));
        assert!(ll_only.can_route_ipv6(ll_dst));

        // ULA only (e.g. VirtualBox NAT fd17::) cannot reach public IPv6, only ULA/link-local.
        let ula_only = mk(true, &["fe80::1", "fd17:625c:f037:2:2d10:79b1:b3e5:21d5"]);
        assert!(!ula_only.can_route_ipv6(public_dst));
        assert!(ula_only.can_route_ipv6(ula_dst));

        // Global unicast adapter can reach public, ULA, and link-local destinations.
        let global = mk(true, &["fe80::1", "2001:db8::42"]);
        assert!(global.can_route_ipv6(public_dst));
        assert!(global.can_route_ipv6(ula_dst));
        assert!(global.can_route_ipv6(ll_dst));

        // Disconnected adapter never routes IPv6.
        assert!(!mk(false, &["2001:db8::42"]).can_route_ipv6(public_dst));
    }

    #[test]
    fn proxy_chain_resolves_dial_order_and_rejects_cycles_missing_and_depth_limit() {
        let mk_proxy = |id: Uuid, name: &str, upstream: Option<Uuid>| Proxy {
            id,
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: upstream,
            dns_server_id: None,
        };

        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let id_c = Uuid::new_v4();

        // Valid 3-hop chain: A -> B -> C (dial C first, then B, then A).
        let cfg = Config {
            proxies: vec![
                mk_proxy(id_a, "A", Some(id_b)),
                mk_proxy(id_b, "B", Some(id_c)),
                mk_proxy(id_c, "C", None),
            ],
            ..Config::default()
        };
        cfg.validate().unwrap();
        let dial_order: Vec<Uuid> = cfg
            .resolve_proxy_chain(id_a)
            .unwrap()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(dial_order, vec![id_c, id_b, id_a]);

        // Self-cycle rejected.
        let self_cycle = Config {
            proxies: vec![mk_proxy(id_a, "A", Some(id_a))],
            ..Config::default()
        };
        assert!(matches!(
            self_cycle.validate(),
            Err(ConfigError::ProxyChainCycle { .. })
        ));

        // 3-hop cycle rejected.
        let cycle = Config {
            proxies: vec![
                mk_proxy(id_a, "A", Some(id_b)),
                mk_proxy(id_b, "B", Some(id_c)),
                mk_proxy(id_c, "C", Some(id_a)),
            ],
            ..Config::default()
        };
        assert!(matches!(
            cycle.validate(),
            Err(ConfigError::ProxyChainCycle { .. })
        ));

        // Missing upstream rejected.
        let missing = Config {
            proxies: vec![mk_proxy(id_a, "A", Some(id_b))],
            ..Config::default()
        };
        assert!(matches!(
            missing.validate(),
            Err(ConfigError::MissingUpstreamProxy {
                proxy_id,
                upstream_id
            }) if proxy_id == id_a && upstream_id == id_b
        ));

        // Depth > MAX_PROXY_CHAIN_HOPS rejected.
        let ids: Vec<Uuid> = (0..=MAX_PROXY_CHAIN_HOPS).map(|_| Uuid::new_v4()).collect();
        let deep_proxies: Vec<Proxy> = ids
            .iter()
            .enumerate()
            .map(|(i, &id)| {
                let up = ids.get(i + 1).copied();
                mk_proxy(id, &format!("P{i}"), up)
            })
            .collect();
        let deep = Config {
            proxies: deep_proxies,
            ..Config::default()
        };
        assert!(matches!(
            deep.validate(),
            Err(ConfigError::ProxyChainTooDeep { .. })
        ));

        // Legacy JSON without upstream_proxy_id still deserializes cleanly.
        let legacy_json = format!(
            r#"{{"id":"{id_a}","name":"Legacy","kind":"http","host":"127.0.0.1","port":8080}}"#
        );
        let legacy: Proxy = serde_json::from_str(&legacy_json).unwrap();
        assert!(legacy.upstream_proxy_id.is_none());
        assert!(legacy.dns_server_id.is_none());
    }

    #[test]
    fn dns_server_validation_and_bootstrap_loop_detection_work() {
        let dns_id = Uuid::new_v4();
        let proxy_id = Uuid::new_v4();

        // Valid DoH server routed via an IP-literal proxy.
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: proxy_id,
            name: "socks".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: Some(dns_id),
        });
        cfg.dns_servers.push(DnsServer {
            id: dns_id,
            name: "Cloudflare DoH".into(),
            kind: DnsKind::Doh,
            endpoint: "https://cloudflare-dns.com/dns-query".into(),
            port: None,
            tls_server_name: None,
            route_via: Target::Proxy(proxy_id),
        });
        cfg.adapter_dns.insert("{WIFI}".into(), dns_id);
        cfg.settings.default_dns_id = Some(dns_id);
        cfg.validate().unwrap();

        // Bootstrap loop: proxy uses a domain hostname AND points to dns_id, which routes via proxy_id.
        cfg.proxies[0].host = "proxy.example.com".into();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::DnsBootstrapLoop { .. })
        ));

        // Fix loop and verify DoH rejects non-https URL.
        cfg.proxies[0].dns_server_id = None;
        cfg.dns_servers[0].endpoint = "http://1.1.1.1/dns-query".into();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidDnsServer { .. })
        ));

        // Fix DoH, verify dangling adapter_dns fails.
        cfg.dns_servers[0].endpoint = "https://1.1.1.1/dns-query".into();
        cfg.adapter_dns.insert("{LAN}".into(), Uuid::new_v4());
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::MissingDnsServer { .. })
        ));

        // UDP endpoint rejects domain name.
        cfg.adapter_dns.clear();
        cfg.dns_servers[0].kind = DnsKind::Udp;
        cfg.dns_servers[0].endpoint = "dns.google".into();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidDnsServer { .. })
        ));
    }

    #[test]
    fn hotspot_config_defaults_validation_and_sanitization() {
        // Legacy JSON without `hotspot` deserializes cleanly.
        let legacy: Config = serde_json::from_str(r#"{"version":1}"#).unwrap();
        assert!(!legacy.hotspot.enabled);
        assert_eq!(legacy.hotspot.band, HotspotBand::Auto);
        assert_eq!(legacy.hotspot.client_udp_policy, HotspotUdpPolicy::Block);

        // SSID length validation.
        let mut cfg = Config::default();
        cfg.hotspot.ssid = Some("".into());
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidHotspotConfig(_))
        ));
        cfg.hotspot.ssid = Some("A".repeat(33));
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidHotspotConfig(_))
        ));
        cfg.hotspot.ssid = Some("EasyProxy-AP".into());
        cfg.hotspot.credential_key = Some("hotspot:passphrase".into());
        assert!(cfg.validate().is_ok());

        // Dangling DNS server reference rejected.
        cfg.hotspot.dns_server_id = Some(Uuid::new_v4());
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::MissingDnsServer { .. })
        ));
        cfg.hotspot.dns_server_id = None;

        // Export strips hotspot credential_key too.
        let exported = cfg.export_sanitized();
        assert!(exported.hotspot.credential_key.is_none());
        assert!(cfg.hotspot.credential_key.is_some());
    }
}
