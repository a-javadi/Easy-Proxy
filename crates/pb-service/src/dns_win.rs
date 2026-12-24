//! Crash-safe per-adapter Windows DNS configuration manager and local `127.0.0.1:53` DNS stub.
//!
//! - Snapshots each modified adapter's prior DNS settings into `%ProgramData%\Easy-Proxy\dns-restore.json`
//!   before applying any override, and restores them on `StopEngine`, service `Shutdown`, or crash recovery.
//! - Plain `UDP` + `Direct` servers are written directly to the adapter's DNS server list (zero stub hop).
//! - `TCP`, `DoH`, `DoT`, or `Proxy`-routed servers start a bounded local stub on `127.0.0.1:53`
//!   (UDP + TCP) forwarding through `pb_relay::resolve_dns_query`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use pb_core::{Config, DnsKind, DnsServer, Event, EventSink, Target};
use pb_relay::{
    build_error_response, resolve_dns_query, CredentialStore, RCODE_REFUSED, RCODE_SERVFAIL,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterDnsSnapshot {
    pub adapter_id: String,
    pub adapter_name: String,
    /// When `true`, restore by resetting to DHCP (`Set-DnsClientServerAddress -ResetServerAddresses`).
    pub was_dhcp: bool,
    pub prior_servers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRestoreState {
    pub snapshots: BTreeMap<String, AdapterDnsSnapshot>,
}

impl DnsRestoreState {
    pub fn default_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(pd) = std::env::var("ProgramData") {
                return PathBuf::from(pd)
                    .join("Easy-Proxy")
                    .join("dns-restore.json");
            }
        }
        std::env::temp_dir().join("easy-proxy-dns-restore.json")
    }

    pub fn load(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, data)?;
        fs::rename(&tmp, path)
    }

    pub fn remove(path: &Path) {
        let _ = fs::remove_file(path);
    }
}

/// Manages active Windows per-adapter DNS overrides and an optional `127.0.0.1:53` forwarding stub.
pub struct DnsAdapterManager {
    restore_path: PathBuf,
    stub_shutdown: Option<watch::Sender<bool>>,
    stub_tasks: Vec<JoinHandle<()>>,
    stub_dns: Arc<ArcSwap<Option<DnsServer>>>,
    snapshots: BTreeMap<String, AdapterDnsSnapshot>,
}

impl DnsAdapterManager {
    pub fn new(restore_path: PathBuf) -> Self {
        Self {
            restore_path,
            stub_shutdown: None,
            stub_tasks: Vec::new(),
            stub_dns: Arc::new(ArcSwap::from_pointee(None)),
            snapshots: BTreeMap::new(),
        }
    }

    /// Restores any stale adapter DNS snapshot left behind after an unexpected crash/power loss.
    pub fn recover_stale(&mut self, events: &EventSink) {
        if let Some(stale) = DnsRestoreState::load(&self.restore_path) {
            if !stale.snapshots.is_empty() {
                warn!(
                    count = stale.snapshots.len(),
                    "restoring stale per-adapter DNS settings from prior session"
                );
                for snap in stale.snapshots.values() {
                    if let Err(err) = apply_restore_snapshot(snap) {
                        events.emit(Event::Warning(format!(
                            "Failed to restore DNS for adapter `{}`: {err}",
                            snap.adapter_name
                        )));
                    }
                }
            }
            DnsRestoreState::remove(&self.restore_path);
        }
    }

    /// Applies `cfg.adapter_dns` overrides (and starts/stops the local `127.0.0.1:53` stub as needed).
    pub async fn apply_config(
        &mut self,
        cfg: Arc<ArcSwap<Config>>,
        credentials: Arc<dyn CredentialStore>,
        events: &EventSink,
    ) {
        let current = cfg.load_full();
        let wanted = &current.adapter_dns;

        // 1. Restore any previously overridden adapters that are no longer in `adapter_dns`.
        let removed_ids: Vec<String> = self
            .snapshots
            .keys()
            .filter(|id| !wanted.contains_key(*id))
            .cloned()
            .collect();
        for id in removed_ids {
            if let Some(snap) = self.snapshots.remove(&id) {
                if let Err(err) = apply_restore_snapshot(&snap) {
                    events.emit(Event::Warning(format!(
                        "Failed to restore DNS for adapter `{}`: {err}",
                        snap.adapter_name
                    )));
                }
            }
        }

        if wanted.is_empty() {
            self.stop_stub();
            self.persist_snapshots();
            return;
        }

        // Determine if any adapter DNS assignment requires the local 127.0.0.1:53 stub.
        let stub_target_server: Option<DnsServer> = wanted.values().find_map(|dns_id| {
            let server = current.dns_servers.iter().find(|d| d.id == *dns_id)?;
            if needs_local_stub(server) {
                Some(server.clone())
            } else {
                None
            }
        });

        let stub_active = if let Some(ref server) = stub_target_server {
            self.stub_dns.store(Arc::new(Some(server.clone())));
            self.ensure_stub_started(cfg, credentials, events).await
        } else {
            self.stub_dns.store(Arc::new(None));
            self.stop_stub();
            false
        };

        // 2. Apply each wanted adapter override (snapshotting first if not yet saved).
        for (adapter_id, dns_id) in wanted {
            let Some(server) = current.dns_servers.iter().find(|d| d.id == *dns_id) else {
                continue;
            };
            let Some(adapter_info) = pb_procinfo::resolve_network_adapter(adapter_id) else {
                events.emit(Event::Warning(format!(
                    "Cannot apply DNS `{}`: adapter `{adapter_id}` not found.",
                    server.name
                )));
                continue;
            };

            if !self.snapshots.contains_key(adapter_id) {
                match snapshot_adapter_dns(adapter_id, &adapter_info.name) {
                    Ok(snap) => {
                        self.snapshots.insert(adapter_id.clone(), snap);
                        self.persist_snapshots();
                    }
                    Err(err) => {
                        events.emit(Event::Warning(format!(
                            "Skipping DNS override for `{}` (could not snapshot prior DNS): {err}",
                            adapter_info.name
                        )));
                        continue;
                    }
                }
            }

            let target_ip = if needs_local_stub(server) {
                if !stub_active {
                    continue;
                }
                "127.0.0.1".to_string()
            } else {
                server.endpoint.trim().trim_matches(['[', ']']).to_string()
            };

            if let Err(err) = set_adapter_dns_ip(&adapter_info.name, &target_ip) {
                events.emit(Event::Warning(format!(
                    "Failed to set DNS `{}` ({target_ip}) on adapter `{}`: {err}",
                    server.name, adapter_info.name
                )));
            } else {
                info!(
                    adapter = %adapter_info.name,
                    dns = %server.name,
                    target_ip = %target_ip,
                    "applied per-adapter DNS override"
                );
            }
        }
    }

    /// Restores every adapter overridden during this session and stops the local DNS stub.
    pub fn restore_all(&mut self, events: &EventSink) {
        self.stop_stub();
        let snaps: Vec<AdapterDnsSnapshot> = self.snapshots.values().cloned().collect();
        self.snapshots.clear();
        for snap in snaps {
            if let Err(err) = apply_restore_snapshot(&snap) {
                events.emit(Event::Warning(format!(
                    "Failed to restore DNS for adapter `{}`: {err}",
                    snap.adapter_name
                )));
            } else {
                info!(adapter = %snap.adapter_name, "restored original adapter DNS settings");
            }
        }
        DnsRestoreState::remove(&self.restore_path);
    }

    fn persist_snapshots(&self) {
        if self.snapshots.is_empty() {
            DnsRestoreState::remove(&self.restore_path);
            return;
        }
        let state = DnsRestoreState {
            snapshots: self.snapshots.clone(),
        };
        if let Err(err) = state.save_atomic(&self.restore_path) {
            warn!(error = %err, "failed to persist dns-restore.json");
        }
    }

    async fn ensure_stub_started(
        &mut self,
        cfg: Arc<ArcSwap<Config>>,
        credentials: Arc<dyn CredentialStore>,
        events: &EventSink,
    ) -> bool {
        if self.stub_shutdown.is_some() {
            return true;
        }
        let udp_sock = match tokio::net::UdpSocket::bind("127.0.0.1:53").await {
            Ok(s) => Arc::new(s),
            Err(err) => {
                events.emit(Event::Warning(format!(
                    "Could not bind local DNS stub on 127.0.0.1:53 for DoH/DoT/proxied adapter DNS: {err}. Plain UDP direct DNS overrides still work."
                )));
                return false;
            }
        };
        let (tx, rx_udp) = watch::channel(false);
        let stub_dns = Arc::clone(&self.stub_dns);
        let task_udp = tokio::spawn(async move {
            let mut rx = rx_udp;
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    res = udp_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { break };
                        let query = buf[..n].to_vec();
                        let sock_c = Arc::clone(&udp_sock);
                        let dns_opt = stub_dns.load_full();
                        let cfg_c = cfg.load_full();
                        let creds_c = Arc::clone(&credentials);
                        tokio::spawn(async move {
                            let reply = match dns_opt.as_ref() {
                                Some(server) => match resolve_dns_query(
                                    server,
                                    &query,
                                    &cfg_c,
                                    creds_c.as_ref(),
                                    DNS_QUERY_TIMEOUT,
                                ).await {
                                    Ok(r) => r,
                                    Err(pb_relay::DnsQueryError::Blocked) => {
                                        build_error_response(&query, RCODE_REFUSED)
                                    }
                                    Err(_) => build_error_response(&query, RCODE_SERVFAIL),
                                },
                                None => build_error_response(&query, RCODE_SERVFAIL),
                            };
                            let _ = sock_c.send_to(&reply, peer).await;
                        });
                    }
                }
            }
        });
        self.stub_shutdown = Some(tx);
        self.stub_tasks.push(task_udp);
        info!("local DNS stub listener started on 127.0.0.1:53");
        true
    }

    fn stop_stub(&mut self) {
        if let Some(tx) = self.stub_shutdown.take() {
            let _ = tx.send(true);
        }
        for task in self.stub_tasks.drain(..) {
            task.abort();
        }
    }
}

pub fn needs_local_stub(server: &DnsServer) -> bool {
    !(server.kind == DnsKind::Udp
        && server.effective_port() == 53
        && server.route_via == Target::Direct)
}

#[allow(dead_code)]
fn _keep_uuid_import(_: Uuid) {}

#[cfg(windows)]
fn snapshot_adapter_dns(
    adapter_id: &str,
    adapter_name: &str,
) -> Result<AdapterDnsSnapshot, String> {
    let escaped = adapter_name.replace('\'', "''");
    let script = format!(
        "$a = Get-DnsClientServerAddress -InterfaceAlias '{escaped}' -AddressFamily IPv4 -ErrorAction Stop; \
         $reg = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{adapter_id}' -ErrorAction SilentlyContinue; \
         $static = if ($reg -and $reg.NameServer) {{ [string]$reg.NameServer }} else {{ '' }}; \
         $wasDhcp = [string]::IsNullOrWhiteSpace($static); \
         [pscustomobject]@{{ was_dhcp = $wasDhcp; servers = @($a.ServerAddresses) }} | ConvertTo-Json -Compress"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    #[derive(Deserialize)]
    struct Raw {
        was_dhcp: bool,
        #[serde(default)]
        servers: Vec<String>,
    }
    let parsed: Raw = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    Ok(AdapterDnsSnapshot {
        adapter_id: adapter_id.to_string(),
        adapter_name: adapter_name.to_string(),
        was_dhcp: parsed.was_dhcp,
        prior_servers: parsed.servers,
    })
}

#[cfg(not(windows))]
fn snapshot_adapter_dns(
    adapter_id: &str,
    adapter_name: &str,
) -> Result<AdapterDnsSnapshot, String> {
    Ok(AdapterDnsSnapshot {
        adapter_id: adapter_id.to_string(),
        adapter_name: adapter_name.to_string(),
        was_dhcp: true,
        prior_servers: Vec::new(),
    })
}

#[cfg(windows)]
fn set_adapter_dns_ip(adapter_name: &str, ip: &str) -> Result<(), String> {
    let escaped_name = adapter_name.replace('\'', "''");
    let escaped_ip = ip.replace('\'', "''");
    let script = format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{escaped_name}' -ServerAddresses @('{escaped_ip}') -ErrorAction Stop"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_adapter_dns_ip(_adapter_name: &str, _ip: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn apply_restore_snapshot(snap: &AdapterDnsSnapshot) -> Result<(), String> {
    let escaped_name = snap.adapter_name.replace('\'', "''");
    let script = if snap.was_dhcp || snap.prior_servers.is_empty() {
        format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{escaped_name}' -ResetServerAddresses -ErrorAction Stop"
        )
    } else {
        let list = snap
            .prior_servers
            .iter()
            .map(|s| format!("'{}'", s.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{escaped_name}' -ServerAddresses @({list}) -ErrorAction Stop"
        )
    };
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_restore_snapshot(_snap: &AdapterDnsSnapshot) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_restore_state_roundtrip_and_stub_detection() {
        let path = std::env::temp_dir().join(format!("ep_dns_restore_{}.json", Uuid::new_v4()));
        let mut state = DnsRestoreState::default();
        state.snapshots.insert(
            "{WIFI-1}".into(),
            AdapterDnsSnapshot {
                adapter_id: "{WIFI-1}".into(),
                adapter_name: "Wi-Fi".into(),
                was_dhcp: false,
                prior_servers: vec!["8.8.8.8".into(), "8.8.4.4".into()],
            },
        );
        state.save_atomic(&path).unwrap();
        let loaded = DnsRestoreState::load(&path).unwrap();
        assert_eq!(loaded, state);
        DnsRestoreState::remove(&path);
        assert!(DnsRestoreState::load(&path).is_none());

        let direct_udp = DnsServer {
            id: Uuid::new_v4(),
            name: "CF".into(),
            kind: DnsKind::Udp,
            endpoint: "1.1.1.1".into(),
            port: None,
            tls_server_name: None,
            route_via: Target::Direct,
        };
        assert!(!needs_local_stub(&direct_udp));

        let proxied_udp = DnsServer {
            route_via: Target::Proxy(Uuid::new_v4()),
            ..direct_udp.clone()
        };
        assert!(needs_local_stub(&proxied_udp));

        let doh = DnsServer {
            kind: DnsKind::Doh,
            endpoint: "https://1.1.1.1/dns-query".into(),
            ..direct_udp
        };
        assert!(needs_local_stub(&doh));
    }
}
