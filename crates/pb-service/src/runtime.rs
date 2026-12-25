//! Privileged service runtime hosting `Engine`, `ProcessTracker`, `ServiceCredentials`,
//! 500ms loop-guard refresh, proxy health cache, and Windows Firewall rule management.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use chrono::Utc;
use dashmap::DashMap;
use pb_core::{
    analyze_routing_graph, clean_exe_path, normalize_exe_path, Config, ConfigError, DnsHealth,
    EngineStatus, Event, EventSink, Interceptor, ProcessTracker, Proxy, ProxyHealth,
    ProxyHealthState, UpdatePhase, UpdateProgress,
};
use pb_intercept::MockInterceptor;
use pb_procinfo::{
    find_local_tcp_listener_pids_by_port, is_elevated, resolve_network_adapter, ProcessMonitor,
};
use pb_proxy::{
    test_proxy_chain as run_proxy_chain_health_check, OutboundBind, ProxyCredentials, ProxyEndpoint,
};
use pb_relay::{CredentialStore, Engine, RelayConfig};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, warn};
use uuid::Uuid;

use crate::credentials::{scrub_credentials_map, scrub_string, ServiceCredentials};
use crate::dns_win::{DnsAdapterManager, DnsRestoreState};
use crate::hotspot::{HotspotManager, HotspotRestoreState};
use crate::protocol::{RpcError, RpcMethod, RpcValue, ServiceInfo, ServiceMode, PROTOCOL_VERSION};

const PROXY_HEALTH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HEALTH_CHECKS: usize = 4;

/// Core runtime state owned by `easy-proxy-service` (and testable in-process with `MockInterceptor`).
pub struct ServiceRuntime {
    service_mode: ServiceMode,
    requires_elevation: bool,
    shared_config: Arc<ArcSwap<Config>>,
    tracker: Arc<ProcessTracker>,
    _monitor: Option<Arc<ProcessMonitor>>,
    credentials: Arc<ServiceCredentials>,
    engine: Arc<Engine>,
    events: EventSink,
    engine_rx: Mutex<Option<broadcast::Receiver<Event>>>,
    forward_task: Mutex<Option<JoinHandle<()>>>,
    proxy_health: Arc<DashMap<Uuid, ProxyHealth>>,
    loop_guard_task: AsyncMutex<Option<JoinHandle<()>>>,
    dns_manager: AsyncMutex<DnsAdapterManager>,
    hotspot_manager: AsyncMutex<HotspotManager>,
    op_lock: AsyncMutex<()>,
    shutdown_tx: watch::Sender<bool>,
}

impl ServiceRuntime {
    /// Initializes the production runtime using the platform interceptor
    /// (`WinDivertInterceptor` on Windows, `MockInterceptor` elsewhere) and live `ProcessMonitor`.
    pub fn new(initial_config: Config, service_mode: ServiceMode) -> Result<Self> {
        initial_config.validate()?;
        let shared_config = Arc::new(ArcSwap::from_pointee(initial_config));
        let tracker = Arc::new(ProcessTracker::new());

        let monitor = match ProcessMonitor::start(Arc::clone(&tracker)) {
            Ok(mon) => Some(Arc::new(mon)),
            Err(err) => {
                warn!("ProcessMonitor failed to start: {err}");
                None
            }
        };

        let credentials = Arc::new(ServiceCredentials::new());
        let (interceptor, requires_elevation) = build_platform_interceptor(
            Arc::clone(&shared_config),
            Arc::clone(&tracker),
            monitor.clone(),
            Arc::clone(&credentials),
        );

        Self::with_shared_parts_and_creds(
            shared_config,
            tracker,
            monitor,
            credentials,
            interceptor,
            requires_elevation,
            service_mode,
        )
    }

    /// Initializes a runtime backed by [`MockInterceptor`] (no WinDivert driver or admin rights).
    pub fn with_mock(
        initial_config: Config,
        service_mode: ServiceMode,
    ) -> Result<(Self, Arc<MockInterceptor>)> {
        initial_config.validate()?;
        let shared_config = Arc::new(ArcSwap::from_pointee(initial_config));
        let tracker = Arc::new(ProcessTracker::new());
        let mock = Arc::new(MockInterceptor::new());
        let runtime = Self::with_shared_parts(
            shared_config,
            tracker,
            None,
            Arc::clone(&mock) as Arc<dyn Interceptor>,
            false,
            service_mode,
        )?;
        Ok((runtime, mock))
    }

    /// Initializes a runtime with an explicit custom `Interceptor` and optional `ProcessMonitor`.
    pub fn with_interceptor(
        initial_config: Config,
        service_mode: ServiceMode,
        interceptor: Arc<dyn Interceptor>,
        monitor: Option<Arc<ProcessMonitor>>,
        requires_elevation: bool,
    ) -> Result<Self> {
        initial_config.validate()?;
        let shared_config = Arc::new(ArcSwap::from_pointee(initial_config));
        let tracker = Arc::new(ProcessTracker::new());
        Self::with_shared_parts(
            shared_config,
            tracker,
            monitor,
            interceptor,
            requires_elevation,
            service_mode,
        )
    }

    fn with_shared_parts(
        shared_config: Arc<ArcSwap<Config>>,
        tracker: Arc<ProcessTracker>,
        monitor: Option<Arc<ProcessMonitor>>,
        interceptor: Arc<dyn Interceptor>,
        requires_elevation: bool,
        service_mode: ServiceMode,
    ) -> Result<Self> {
        Self::with_shared_parts_and_creds(
            shared_config,
            tracker,
            monitor,
            Arc::new(ServiceCredentials::new()),
            interceptor,
            requires_elevation,
            service_mode,
        )
    }

    fn with_shared_parts_and_creds(
        shared_config: Arc<ArcSwap<Config>>,
        tracker: Arc<ProcessTracker>,
        monitor: Option<Arc<ProcessMonitor>>,
        credentials: Arc<ServiceCredentials>,
        interceptor: Arc<dyn Interceptor>,
        requires_elevation: bool,
        service_mode: ServiceMode,
    ) -> Result<Self> {
        let engine = Arc::new(Engine::with_shared_state(
            Arc::clone(&shared_config),
            Arc::clone(&tracker),
            interceptor,
            Arc::clone(&credentials) as Arc<dyn CredentialStore>,
            RelayConfig::default(),
        )?);

        let events = EventSink::new(2048);
        let engine_rx = engine.subscribe();
        let (shutdown_tx, _) = watch::channel(false);

        let mut dns_manager = DnsAdapterManager::new(DnsRestoreState::default_path());
        let mut hotspot_manager = HotspotManager::new(HotspotRestoreState::default_path());
        if service_mode != ServiceMode::Standalone {
            dns_manager.recover_stale(&events);
            hotspot_manager.recover_stale(&events);
        }

        let runtime = Self {
            service_mode,
            requires_elevation,
            shared_config,
            tracker,
            _monitor: monitor,
            credentials,
            engine,
            events,
            engine_rx: Mutex::new(Some(engine_rx)),
            forward_task: Mutex::new(None),
            proxy_health: Arc::new(DashMap::new()),
            loop_guard_task: AsyncMutex::new(None),
            dns_manager: AsyncMutex::new(dns_manager),
            hotspot_manager: AsyncMutex::new(hotspot_manager),
            op_lock: AsyncMutex::new(()),
            shutdown_tx,
        };
        runtime.ensure_event_forwarder();
        Ok(runtime)
    }

    /// Ensures engine broadcast events are being forwarded into the runtime event sink.
    pub fn ensure_event_forwarder(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut rx_guard = self.engine_rx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut rx) = rx_guard.take() else {
            return;
        };
        let sink = self.events.clone();
        let task = handle.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => sink.emit(ev),
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "service event forwarder lagged; dropped events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        *self.forward_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
    }

    pub fn service_mode(&self) -> ServiceMode {
        self.service_mode
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    pub fn tracker(&self) -> &Arc<ProcessTracker> {
        &self.tracker
    }

    pub fn credentials(&self) -> &Arc<ServiceCredentials> {
        &self.credentials
    }

    pub fn shared_config(&self) -> &Arc<ArcSwap<Config>> {
        &self.shared_config
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.ensure_event_forwarder();
        self.events.subscribe()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn request_shutdown_signal(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn proxy_health_map(&self) -> HashMap<Uuid, ProxyHealth> {
        self.proxy_health
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }

    /// Dispatches one decoded [`RpcMethod`] against the runtime.
    pub async fn handle_method(
        &self,
        method: RpcMethod,
    ) -> std::result::Result<RpcValue, RpcError> {
        self.ensure_event_forwarder();

        match method {
            RpcMethod::Hello { client_version } => {
                if client_version == 0 || client_version > PROTOCOL_VERSION {
                    return Err(RpcError::new(
                        "UNSUPPORTED_PROTOCOL_VERSION",
                        format!(
                            "client protocol version {client_version} is not supported (service supports version {PROTOCOL_VERSION})"
                        ),
                    ));
                }
                Ok(RpcValue::Hello(ServiceInfo {
                    protocol_version: PROTOCOL_VERSION,
                    service_pid: std::process::id(),
                    elevated: is_elevated(),
                    service_mode: self.service_mode,
                }))
            }
            RpcMethod::ApplyConfig {
                config,
                mut credentials,
            } => {
                if let Err(err) = config.validate() {
                    scrub_credentials_map(&mut credentials);
                    return Err(map_config_error(err));
                }
                let _op = self.op_lock.lock().await;
                self.credentials
                    .sync_from_map(std::mem::take(&mut credentials));
                self.engine
                    .apply_config(config.clone())
                    .map_err(|e| map_anyhow_error(&e))?;
                self.refresh_loop_guard_now(&config);
                self.emit_graph_warnings(&config);
                self.prune_proxy_health(&config);
                if self.engine.status() == EngineStatus::Running {
                    self.dns_manager
                        .lock()
                        .await
                        .apply_config(
                            Arc::clone(&self.shared_config),
                            Arc::clone(&self.credentials) as Arc<dyn CredentialStore>,
                            &self.events,
                        )
                        .await;
                }
                Ok(RpcValue::Status(self.engine.status()))
            }
            RpcMethod::StartEngine {
                config,
                mut credentials,
            } => {
                if let Err(err) = config.validate() {
                    scrub_credentials_map(&mut credentials);
                    return Err(map_config_error(err));
                }
                if self.requires_elevation && !is_elevated() {
                    scrub_credentials_map(&mut credentials);
                    return Err(RpcError::new(
                        "NOT_ELEVATED",
                        "Administrator privileges are required to start packet interception.",
                    ));
                }

                let _op = self.op_lock.lock().await;
                self.credentials
                    .sync_from_map(std::mem::take(&mut credentials));
                self.engine
                    .apply_config(config.clone())
                    .map_err(|e| map_anyhow_error(&e))?;
                self.refresh_loop_guard_now(&config);
                self.emit_graph_warnings(&config);
                self.prune_proxy_health(&config);
                self.engine
                    .start()
                    .await
                    .map_err(|e| map_anyhow_error(&e))?;
                self.dns_manager
                    .lock()
                    .await
                    .apply_config(
                        Arc::clone(&self.shared_config),
                        Arc::clone(&self.credentials) as Arc<dyn CredentialStore>,
                        &self.events,
                    )
                    .await;
                self.start_loop_guard_task().await;
                Ok(RpcValue::Status(self.engine.status()))
            }
            RpcMethod::StopEngine => {
                let _op = self.op_lock.lock().await;
                self.stop_engine_locked().await?;
                Ok(RpcValue::Status(self.engine.status()))
            }
            RpcMethod::GetStatus => Ok(RpcValue::Status(self.engine.status())),
            RpcMethod::TestProxy {
                config,
                mut credentials,
                id,
            } => {
                if let Err(err) = config.validate() {
                    scrub_credentials_map(&mut credentials);
                    return Err(map_config_error(err));
                }
                self.credentials
                    .upsert_from_map(std::mem::take(&mut credentials));
                let health = self.test_proxy_with_config(&config, id).await;
                Ok(RpcValue::ProxyHealth(health))
            }
            RpcMethod::TestAllProxies {
                config,
                mut credentials,
            } => {
                if let Err(err) = config.validate() {
                    scrub_credentials_map(&mut credentials);
                    return Err(map_config_error(err));
                }
                self.credentials
                    .upsert_from_map(std::mem::take(&mut credentials));
                self.prune_proxy_health(&config);
                let map = self.test_all_proxies_with_config(Arc::new(config)).await;
                Ok(RpcValue::ProxyHealthMap(map))
            }
            RpcMethod::TestProxyDraft {
                proxy,
                mut password,
                test_url,
            } => {
                if let Err(err) = validate_proxy_for_test(&proxy) {
                    if let Some(ref mut pw) = password {
                        scrub_string(pw);
                    }
                    return Err(err);
                }
                let mut pw = password.take();
                let mut ep =
                    match build_proxy_endpoint(&proxy, pw.take(), self.credentials.as_ref()) {
                        Ok(ep) => ep,
                        Err(err) => {
                            if let Some(ref mut raw) = password {
                                scrub_string(raw);
                            }
                            return Ok(RpcValue::ProxyHealth(ProxyHealth {
                                state: ProxyHealthState::Down,
                                ok: false,
                                latency_ms: None,
                                error: Some(err),
                                checked_at: Utc::now(),
                            }));
                        }
                    };
                let health = run_proxy_chain_health_check(
                    std::slice::from_ref(&ep),
                    &test_url,
                    PROXY_HEALTH_TIMEOUT,
                )
                .await;
                if let Some(ref mut creds) = ep.credentials {
                    scrub_string(&mut creds.password);
                }
                Ok(RpcValue::ProxyHealth(health))
            }
            RpcMethod::TestDnsServer {
                config,
                mut credentials,
                id,
            } => {
                if let Err(err) = config.validate() {
                    scrub_credentials_map(&mut credentials);
                    return Err(map_config_error(err));
                }
                let creds = ServiceCredentials::new();
                creds.sync_from_map(std::mem::take(&mut credentials));
                let health = match config.dns_servers.iter().find(|d| d.id == id) {
                    Some(server) => {
                        let h = pb_relay::test_dns_server(
                            server,
                            "example.com",
                            &config,
                            &creds,
                            Duration::from_secs(5),
                        )
                        .await;
                        self.events.emit(Event::DnsHealth {
                            id,
                            health: h.clone(),
                        });
                        h
                    }
                    None => DnsHealth {
                        ok: false,
                        latency_ms: None,
                        resolved_ip: None,
                        error: Some(format!("DNS server {id} not found")),
                        checked_at: Utc::now(),
                    },
                };
                creds.clear();
                Ok(RpcValue::DnsHealth(health))
            }
            RpcMethod::GetHotspotStatus => {
                let st = self.hotspot_manager.lock().await.status();
                Ok(RpcValue::HotspotStatus(st))
            }
            RpcMethod::StartHotspot {
                config,
                mut passphrase,
            } => {
                let pw_opt = passphrase.take();
                let res = self.hotspot_manager.lock().await.start(
                    config.as_ref(),
                    pw_opt.as_deref(),
                    &self.events,
                );
                if let Some(mut pw) = pw_opt {
                    scrub_string(&mut pw);
                }
                match res {
                    Ok(st) => Ok(RpcValue::HotspotStatus(st)),
                    Err(msg) => Err(RpcError::new("HOTSPOT_ERROR", msg)),
                }
            }
            RpcMethod::StopHotspot => {
                let res = self.hotspot_manager.lock().await.stop(&self.events);
                match res {
                    Ok(st) => Ok(RpcValue::HotspotStatus(st)),
                    Err(msg) => Err(RpcError::new("HOTSPOT_ERROR", msg)),
                }
            }
            RpcMethod::GetChildrenTree { config } => {
                config.validate().map_err(map_config_error)?;
                Ok(RpcValue::ChildrenTree(
                    self.tracker.child_tree_snapshot(&config),
                ))
            }
            RpcMethod::EnsureFirewallRule { exe_paths } => {
                tokio::task::spawn_blocking(move || ensure_firewall_rules_impl(&exe_paths))
                    .await
                    .map_err(|e| RpcError::new("FIREWALL_RULE_FAILED", e.to_string()))??;
                Ok(RpcValue::Ok)
            }
            RpcMethod::CheckForUpdate { current_version } => {
                let info = crate::updater::check_for_update(&current_version, is_elevated())
                    .await
                    .map_err(|e| RpcError::new(e.code(), e.to_string()))?;
                Ok(RpcValue::UpdateInfo(info))
            }
            RpcMethod::InstallUpdate {
                current_version,
                expected_version,
            } => {
                if self.requires_elevation && !is_elevated() {
                    return Err(RpcError::new(
                        "NOT_ELEVATED",
                        "Administrator privileges are required to install silent updates.",
                    ));
                }
                let _op = self.op_lock.lock().await;
                let events = self.events.clone();
                let verified = crate::updater::download_and_verify_update(
                    &current_version,
                    expected_version.as_deref(),
                    move |progress| events.emit(Event::UpdateProgress(progress)),
                )
                .await
                .map_err(|e| RpcError::new(e.code(), e.to_string()))?;

                let version = verified.version.clone();
                let total_bytes = verified.bytes.len() as u64;
                self.events.emit(Event::UpdateProgress(UpdateProgress {
                    phase: UpdatePhase::Staging,
                    version: Some(version.clone()),
                    downloaded_bytes: total_bytes,
                    total_bytes: Some(total_bytes),
                }));

                let stage_version = version.clone();
                let stage_bytes = verified.bytes;
                let staged_path = tokio::task::spawn_blocking(move || {
                    crate::updater::stage_verified_installer_privileged(
                        &stage_version,
                        &stage_bytes,
                    )
                })
                .await
                .map_err(|e| RpcError::new("UPDATE_STAGE_FAILED", e.to_string()))?
                .map_err(|e| RpcError::new(e.code(), e.to_string()))?;

                // Stop interception cleanly and wipe in-memory secrets before handing off to NSIS.
                if let Err(err) = self.stop_engine_locked().await {
                    warn!(error = %err, "failed to stop engine cleanly before update; proceeding");
                }
                if let Ok(mut dm) = self.dns_manager.try_lock() {
                    dm.restore_all(&self.events);
                }
                self.credentials.clear();

                self.events.emit(Event::UpdateProgress(UpdateProgress {
                    phase: UpdatePhase::LaunchingInstaller,
                    version: Some(version.clone()),
                    downloaded_bytes: total_bytes,
                    total_bytes: Some(total_bytes),
                }));

                let pid = tokio::task::spawn_blocking(move || {
                    crate::updater::launch_staged_installer_silent(&staged_path)
                })
                .await
                .map_err(|e| RpcError::new("UPDATE_INSTALL_FAILED", e.to_string()))?
                .map_err(|e| RpcError::new(e.code(), e.to_string()))?;

                Ok(RpcValue::UpdateInstall(
                    crate::updater::UpdateInstallResult {
                        version,
                        silent: true,
                        installer_pid: Some(pid),
                    },
                ))
            }
            RpcMethod::Shutdown => {
                self.shutdown().await?;
                Ok(RpcValue::Ok)
            }
        }
    }

    /// Stops the engine cleanly, clears in-memory credentials, and broadcasts shutdown.
    pub async fn shutdown(&self) -> std::result::Result<(), RpcError> {
        let _op = self.op_lock.lock().await;
        self.stop_engine_locked().await?;
        if let Ok(mut dm) = self.dns_manager.try_lock() {
            dm.restore_all(&self.events);
        }
        if let Ok(mut hm) = self.hotspot_manager.try_lock() {
            hm.restore_if_started(&self.events);
        }
        self.credentials.clear();
        self.request_shutdown_signal();
        Ok(())
    }

    /// Stops the engine cleanly without broadcasting pipe shutdown (used by SCM stop path).
    pub async fn stop_engine(&self) -> std::result::Result<(), RpcError> {
        let _op = self.op_lock.lock().await;
        self.stop_engine_locked().await
    }

    async fn stop_engine_locked(&self) -> std::result::Result<(), RpcError> {
        {
            let mut lg_guard = self.loop_guard_task.lock().await;
            if let Some(handle) = lg_guard.take() {
                handle.abort();
            }
        }
        self.dns_manager.lock().await.restore_all(&self.events);
        self.engine.stop().await.map_err(|e| map_anyhow_error(&e))?;
        Ok(())
    }

    async fn start_loop_guard_task(&self) {
        let mut lg_guard = self.loop_guard_task.lock().await;
        if let Some(old) = lg_guard.take() {
            old.abort();
        }
        let engine_ref = Arc::clone(&self.engine);
        *lg_guard = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            loop {
                ticker.tick().await;
                let cfg = engine_ref.current_config();
                refresh_loop_guard_for_engine(&engine_ref, &cfg);
            }
        }));
    }

    pub fn refresh_loop_guard_now(&self, cfg: &Config) {
        refresh_loop_guard_for_engine(&self.engine, cfg);
    }

    fn emit_graph_warnings(&self, cfg: &Config) {
        let adapters = pb_procinfo::list_network_adapters();
        let report = analyze_routing_graph(cfg, &adapters);
        for warning in report.warnings() {
            self.events.emit(Event::Warning(warning.message.clone()));
        }
    }

    fn prune_proxy_health(&self, cfg: &Config) {
        let valid: HashSet<Uuid> = cfg.proxies.iter().map(|p| p.id).collect();
        self.proxy_health.retain(|id, _| valid.contains(id));
    }

    async fn test_proxy_with_config(&self, cfg: &Config, id: Uuid) -> ProxyHealth {
        if !cfg.proxies.iter().any(|p| p.id == id) {
            return ProxyHealth {
                state: ProxyHealthState::Down,
                ok: false,
                latency_ms: None,
                error: Some(format!("proxy {id} not found")),
                checked_at: Utc::now(),
            };
        }

        let health = match build_proxy_chain_endpoints(cfg, id, self.credentials.as_ref()) {
            Ok(mut chain) => {
                let h = run_proxy_chain_health_check(
                    &chain,
                    &cfg.settings.test_url,
                    PROXY_HEALTH_TIMEOUT,
                )
                .await;
                scrub_chain_credentials(&mut chain);
                h
            }
            Err(err) => ProxyHealth {
                state: ProxyHealthState::Down,
                ok: false,
                latency_ms: None,
                error: Some(err),
                checked_at: Utc::now(),
            },
        };
        self.proxy_health.insert(id, health.clone());
        self.events.emit(Event::ProxyHealth {
            id,
            health: health.clone(),
        });
        health
    }

    async fn test_all_proxies_with_config(&self, cfg: Arc<Config>) -> HashMap<Uuid, ProxyHealth> {
        if cfg.proxies.is_empty() {
            return HashMap::new();
        }
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HEALTH_CHECKS));
        let mut join_set = JoinSet::new();

        for proxy in cfg.proxies.iter().cloned() {
            let sem_ref = Arc::clone(&sem);
            let cfg_ref = Arc::clone(&cfg);
            let creds_ref = Arc::clone(&self.credentials);
            let cache_ref = Arc::clone(&self.proxy_health);
            let events_ref = self.events.clone();
            join_set.spawn(async move {
                let Ok(_permit) = sem_ref.acquire_owned().await else {
                    return None;
                };
                let health =
                    match build_proxy_chain_endpoints(&cfg_ref, proxy.id, creds_ref.as_ref()) {
                        Ok(mut chain) => {
                            let h = run_proxy_chain_health_check(
                                &chain,
                                &cfg_ref.settings.test_url,
                                PROXY_HEALTH_TIMEOUT,
                            )
                            .await;
                            scrub_chain_credentials(&mut chain);
                            h
                        }
                        Err(err) => ProxyHealth {
                            state: ProxyHealthState::Down,
                            ok: false,
                            latency_ms: None,
                            error: Some(err),
                            checked_at: Utc::now(),
                        },
                    };
                cache_ref.insert(proxy.id, health.clone());
                events_ref.emit(Event::ProxyHealth {
                    id: proxy.id,
                    health: health.clone(),
                });
                Some((proxy.id, health))
            });
        }

        let mut results = HashMap::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok(Some((id, health))) = joined {
                results.insert(id, health);
            }
        }
        results
    }
}

impl Drop for ServiceRuntime {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.forward_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        if let Ok(mut lg) = self.loop_guard_task.try_lock() {
            if let Some(handle) = lg.take() {
                handle.abort();
            }
        }
        if let Ok(mut dm) = self.dns_manager.try_lock() {
            dm.restore_all(&self.events);
        }
        if let Ok(mut hm) = self.hotspot_manager.try_lock() {
            hm.restore_if_started(&self.events);
        }
        self.credentials.clear();
    }
}

fn refresh_loop_guard_for_engine(engine: &Engine, cfg: &Config) {
    let local_proxies: Vec<&Proxy> = cfg
        .proxies
        .iter()
        .filter(|p| p.is_local_loopback())
        .collect();
    if local_proxies.is_empty() {
        engine
            .rule_engine()
            .set_local_proxy_bindings(HashMap::new());
        return;
    }
    let local_ports: Vec<u16> = local_proxies.iter().map(|p| p.port).collect();
    let by_port = find_local_tcp_listener_pids_by_port(&local_ports);
    let mut bindings: HashMap<u32, Option<String>> = HashMap::new();
    for proxy in local_proxies {
        let adapter_id = proxy
            .adapter_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(pids) = by_port.get(&proxy.port) {
            for &pid in pids {
                bindings
                    .entry(pid)
                    .and_modify(|existing| {
                        if existing.is_none() && adapter_id.is_some() {
                            *existing = adapter_id.clone();
                        }
                    })
                    .or_insert_with(|| adapter_id.clone());
            }
        }
    }
    // Also protect helper subprocesses spawned by a local proxy listener PID.
    let listener_roots: HashSet<u32> = bindings.keys().copied().collect();
    if !listener_roots.is_empty() {
        let own_pid = std::process::id();
        for (child_pid, root_pid) in engine
            .rule_engine()
            .tracker()
            .descendants_of(&listener_roots)
        {
            if child_pid == 0 || child_pid == 4 || child_pid == own_pid {
                continue;
            }
            if let Some(inherited_adapter) = bindings.get(&root_pid).cloned() {
                bindings.entry(child_pid).or_insert(inherited_adapter);
            }
        }
    }
    engine.rule_engine().set_local_proxy_bindings(bindings);
}

fn scrub_chain_credentials(chain: &mut [ProxyEndpoint]) {
    for ep in chain {
        if let Some(ref mut creds) = ep.credentials {
            scrub_string(&mut creds.password);
        }
    }
}

fn build_proxy_chain_endpoints(
    cfg: &Config,
    proxy_id: Uuid,
    credentials: &dyn CredentialStore,
) -> std::result::Result<Vec<ProxyEndpoint>, String> {
    let hops = cfg
        .resolve_proxy_chain(proxy_id)
        .map_err(|e| e.to_string())?;
    let mut chain = Vec::with_capacity(hops.len());
    for (idx, hop) in hops.into_iter().enumerate() {
        let mut ep = build_proxy_endpoint(hop, None, credentials)?;
        // Only the first-dialed hop binds directly to a local adapter.
        if idx > 0 {
            ep.outbound_bind = None;
        }
        chain.push(ep);
    }
    Ok(chain)
}

fn build_proxy_endpoint(
    proxy: &Proxy,
    explicit_password: Option<String>,
    credentials: &dyn CredentialStore,
) -> std::result::Result<ProxyEndpoint, String> {
    let creds = proxy
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| {
            let password = match explicit_password {
                Some(pw) => pw,
                None => proxy
                    .credential_key
                    .as_deref()
                    .and_then(|k| credentials.get_password(k))
                    .unwrap_or_default(),
            };
            ProxyCredentials {
                username: u.to_string(),
                password,
            }
        });
    let outbound_bind = match proxy
        .adapter_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(adapter_id) if !proxy.is_local_loopback() => {
            let adapter = resolve_network_adapter(adapter_id)
                .ok_or_else(|| format!("network adapter `{adapter_id}` not found"))?;
            Some(OutboundBind::from_adapter(&adapter)?)
        }
        _ => None,
    };
    Ok(ProxyEndpoint {
        kind: proxy.kind,
        host: proxy.host.trim().to_string(),
        port: proxy.port,
        credentials: creds,
        outbound_bind,
    })
}

fn validate_proxy_for_test(proxy: &Proxy) -> std::result::Result<(), RpcError> {
    let host = proxy.host.trim();
    if host.is_empty() || host.len() > 255 || host.chars().any(char::is_whitespace) {
        return Err(RpcError::new(
            "INVALID_PROXY_HOST",
            "Proxy host is required and cannot contain whitespace.",
        ));
    }
    if proxy.port == 0 {
        return Err(RpcError::new(
            "INVALID_PROXY_PORT",
            "Proxy port must be between 1 and 65535.",
        ));
    }
    Ok(())
}

fn map_config_error(err: ConfigError) -> RpcError {
    match &err {
        ConfigError::UnsupportedVersion { .. } => {
            RpcError::new("UNSUPPORTED_CONFIG_VERSION", err.to_string())
        }
        ConfigError::InvalidCidr { .. } => RpcError::new("INVALID_CIDR", err.to_string()),
        ConfigError::ProxyChainCycle { .. }
        | ConfigError::ProxyChainTooDeep { .. }
        | ConfigError::MissingUpstreamProxy { .. } => {
            RpcError::new("INVALID_PROXY_CHAIN", err.to_string())
        }
        ConfigError::InvalidDnsServer { .. }
        | ConfigError::MissingDnsServer { .. }
        | ConfigError::DnsBootstrapLoop { .. } => {
            RpcError::new("INVALID_DNS_CONFIG", err.to_string())
        }
        ConfigError::InvalidHotspotConfig(_) => {
            RpcError::new("INVALID_HOTSPOT_CONFIG", err.to_string())
        }
        ConfigError::Parse(_) => RpcError::new("INVALID_CONFIG_FILE", err.to_string()),
        ConfigError::Read { .. } | ConfigError::Write { .. } => {
            RpcError::new("CONFIG_IO_FAILED", err.to_string())
        }
    }
}

fn map_anyhow_error(err: &anyhow::Error) -> RpcError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("windivert.dll") || lower.contains("windivert") || lower.contains("driver") {
        if lower.contains("access is denied")
            || lower.contains("error 5")
            || lower.contains("elevat")
        {
            return RpcError::new("NOT_ELEVATED", msg);
        }
        return RpcError::new("DRIVER_LOAD_FAILED", msg);
    }
    if lower.contains("cidr") {
        return RpcError::new("INVALID_CIDR", msg);
    }
    RpcError::new("INTERNAL_ERROR", msg)
}

#[cfg(windows)]
fn build_platform_interceptor(
    config: Arc<ArcSwap<Config>>,
    tracker: Arc<ProcessTracker>,
    monitor: Option<Arc<ProcessMonitor>>,
    credentials: Arc<ServiceCredentials>,
) -> (Arc<dyn Interceptor>, bool) {
    use pb_intercept::{DnsPacketHandler, WinDivertConfig, WinDivertInterceptor};
    let rt_handle = tokio::runtime::Handle::try_current().ok();
    let cfg_for_dns = Arc::clone(&config);
    let dns_handler: DnsPacketHandler = Arc::new(move |dns_id, query, reply| {
        let Some(ref handle) = rt_handle else {
            reply(pb_relay::build_error_response(
                &query,
                pb_relay::RCODE_SERVFAIL,
            ));
            return;
        };
        let cfg = cfg_for_dns.load_full();
        let creds = Arc::clone(&credentials);
        handle.spawn(async move {
            let Some(server) = cfg.dns_servers.iter().find(|d| d.id == dns_id) else {
                reply(pb_relay::build_error_response(
                    &query,
                    pb_relay::RCODE_SERVFAIL,
                ));
                return;
            };
            let resp = match pb_relay::resolve_dns_query(
                server,
                &query,
                &cfg,
                creds.as_ref(),
                Duration::from_secs(4),
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(pb_relay::DnsQueryError::Blocked) => {
                    pb_relay::build_error_response(&query, pb_relay::RCODE_REFUSED)
                }
                Err(_) => pb_relay::build_error_response(&query, pb_relay::RCODE_SERVFAIL),
            };
            reply(resp);
        });
    });

    (
        Arc::new(
            WinDivertInterceptor::new(WinDivertConfig::default(), config, tracker, monitor)
                .with_dns_handler(dns_handler),
        ),
        true,
    )
}

#[cfg(not(windows))]
fn build_platform_interceptor(
    _config: Arc<ArcSwap<Config>>,
    _tracker: Arc<ProcessTracker>,
    _monitor: Option<Arc<ProcessMonitor>>,
    _credentials: Arc<ServiceCredentials>,
) -> (Arc<dyn Interceptor>, bool) {
    (Arc::new(MockInterceptor::new()), false)
}

/// Validates and normalizes candidate executable paths for the Windows Firewall allow rule.
fn validate_firewall_exe_paths(exe_paths: &[String]) -> std::result::Result<Vec<String>, RpcError> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(exe_paths.len());
    for raw in exe_paths {
        let trimmed = raw.trim().trim_matches('"');
        let cleaned = clean_exe_path(trimmed);
        if cleaned.is_empty() || cleaned.len() > 1024 {
            return Err(RpcError::new(
                "INVALID_EXE_PATH",
                "Firewall executable path is empty or too long.",
            ));
        }
        if cleaned
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(RpcError::new(
                "INVALID_EXE_PATH",
                "Firewall executable path contains illegal characters.",
            ));
        }
        if !is_valid_rooted_windows_path(&cleaned) {
            return Err(RpcError::new(
                "INVALID_EXE_PATH",
                "Firewall executable path must be a rooted Windows path.",
            ));
        }
        if !cleaned.to_ascii_lowercase().ends_with(".exe") {
            return Err(RpcError::new(
                "INVALID_EXE_EXTENSION",
                "Firewall rule target must end with .exe.",
            ));
        }
        let key = normalize_exe_path(&cleaned);
        if seen.insert(key) {
            out.push(cleaned);
        }
    }
    Ok(out)
}

fn is_valid_rooted_windows_path(cleaned: &str) -> bool {
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return !cleaned[2..].contains(':');
    }
    if let Some(rest) = cleaned.strip_prefix(r"\\") {
        if rest.starts_with('\\') || rest.contains(':') {
            return false;
        }
        let mut parts = rest.split('\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        return !server.is_empty() && !share.is_empty() && !tail.is_empty();
    }
    false
}

#[cfg(windows)]
fn ensure_firewall_rules_impl(exe_paths: &[String]) -> std::result::Result<(), RpcError> {
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const FIREWALL_RULE_NAME: &str = "Easy-Proxy Local Relay";
    const LEGACY_FIREWALL_RULE_NAME: &str = "AppRoute Local Relay";

    if !is_elevated() {
        return Err(RpcError::new(
            "NOT_ELEVATED",
            "Administrator privileges are required to update Windows Firewall rules.",
        ));
    }

    let targets = if exe_paths.is_empty() {
        let current = std::env::current_exe()
            .map_err(|e| RpcError::new("FIREWALL_RULE_FAILED", e.to_string()))?;
        let cleaned = clean_exe_path(&current.to_string_lossy());
        validate_firewall_exe_paths(&[cleaned])?
    } else {
        validate_firewall_exe_paths(exe_paths)?
    };

    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let netsh = sys_root.join("System32").join("netsh.exe");

    // Delete any pre-existing rule (and legacy rule) so updates remain idempotent.
    for old_name in [FIREWALL_RULE_NAME, LEGACY_FIREWALL_RULE_NAME] {
        let mut del = Command::new(&netsh);
        del.creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .args(["advfirewall", "firewall", "delete", "rule"])
            .arg(format!("name={old_name}"));
        let _ = del.output();
    }

    for exe in &targets {
        let mut add = Command::new(&netsh);
        add.creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .args(["advfirewall", "firewall", "add", "rule"])
            .arg(format!("name={FIREWALL_RULE_NAME}"))
            .args(["dir=in", "action=allow", "protocol=TCP"])
            .arg(format!("program={exe}"))
            .args(["profile=any", "enable=yes"]);

        let out = add.output().map_err(|e| {
            RpcError::new("FIREWALL_RULE_FAILED", format!("netsh spawn failed: {e}"))
        })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let combined = match (stderr.is_empty(), stdout.is_empty()) {
                (true, true) => format!("exit code {:?}", out.status.code()),
                (false, true) => stderr,
                (true, false) => stdout,
                (false, false) => format!("{stderr} | {stdout}"),
            };
            let lower = combined.to_ascii_lowercase();
            if lower.contains("requires elevation") || lower.contains("access is denied") {
                return Err(RpcError::new(
                    "NOT_ELEVATED",
                    "Administrator privileges are required to update Windows Firewall rules.",
                ));
            }
            return Err(RpcError::new(
                "FIREWALL_RULE_FAILED",
                format!("netsh failed: {combined}"),
            ));
        }
    }

    info!(count = targets.len(), "ensured Windows Firewall allow rule");
    Ok(())
}

#[cfg(not(windows))]
fn ensure_firewall_rules_impl(exe_paths: &[String]) -> std::result::Result<(), RpcError> {
    if !exe_paths.is_empty() {
        validate_firewall_exe_paths(exe_paths)?;
    }
    Err(RpcError::new(
        "UNSUPPORTED_OS",
        "Windows Firewall rules are only supported on Windows.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::{AppEntry, EngineStatus, ProxyKind, Target};
    use pb_proxy::mock_server::start_mock_socks5;
    use pb_proxy::ProxyCredentials;

    #[tokio::test]
    async fn runtime_lifecycle_health_children_and_shutdown_with_mock() {
        let mock_socks = start_mock_socks5(
            "127.0.0.1:0",
            Some(ProxyCredentials {
                username: "alice".into(),
                password: "secret-password".into(),
            }),
            None,
        )
        .await
        .unwrap();

        let (runtime, _mock) =
            ServiceRuntime::with_mock(Config::default(), ServiceMode::Helper).unwrap();
        let mut events = runtime.subscribe();
        let mut shutdown_rx = runtime.subscribe_shutdown();

        // Hello handshake (valid + invalid protocol version)
        let hello = runtime
            .handle_method(RpcMethod::Hello {
                client_version: PROTOCOL_VERSION,
            })
            .await
            .unwrap();
        assert!(matches!(
            hello,
            RpcValue::Hello(ServiceInfo {
                protocol_version: PROTOCOL_VERSION,
                service_mode: ServiceMode::Helper,
                ..
            })
        ));
        let bad_ver = runtime
            .handle_method(RpcMethod::Hello { client_version: 99 })
            .await
            .unwrap_err();
        assert_eq!(bad_ver.code, "UNSUPPORTED_PROTOCOL_VERSION");

        let proxy_id = Uuid::new_v4();
        let dead_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: proxy_id,
            name: "local".into(),
            kind: ProxyKind::Socks5,
            host: mock_socks.addr.ip().to_string(),
            port: mock_socks.addr.port(),
            username: Some("alice".into()),
            credential_key: Some("proxy:1".into()),
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: dead_id,
            name: "dead".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_id,
            exe_path: r"C:\Apps\Ide.exe".into(),
            display_name: "IDE".into(),
            include_children: true,
            target: Target::Proxy(proxy_id),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        let mut creds = HashMap::new();
        creds.insert("proxy:1".into(), "secret-password".into());

        // StartEngine
        let st = runtime
            .handle_method(RpcMethod::StartEngine {
                config: cfg.clone(),
                credentials: creds.clone(),
            })
            .await
            .unwrap();
        assert_eq!(st, RpcValue::Status(EngineStatus::Running));
        assert_eq!(
            runtime.credentials().get_password("proxy:1").as_deref(),
            Some("secret-password")
        );

        // Verify EngineState events arrived on runtime subscription.
        let mut saw_running = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_running {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, events.recv()).await {
                Ok(Ok(Event::EngineState(EngineStatus::Running))) => saw_running = true,
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
        }
        assert!(saw_running);

        // Populate tracker and query GetChildrenTree
        runtime
            .tracker()
            .on_process_start(100, 1, None, r"C:\Apps\Ide.exe");
        runtime
            .tracker()
            .on_process_start(101, 2, Some(100), r"C:\Tools\helper.exe");
        let tree_val = runtime
            .handle_method(RpcMethod::GetChildrenTree {
                config: cfg.clone(),
            })
            .await
            .unwrap();
        let RpcValue::ChildrenTree(groups) = tree_val else {
            panic!("expected ChildrenTree");
        };
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].app_id, app_id);
        assert_eq!(groups[0].children.len(), 1);

        // TestAllProxies against unreachable port + mock socks5 listener (fast fail on dead port).
        let RpcValue::ProxyHealthMap(health_map) = runtime
            .handle_method(RpcMethod::TestAllProxies {
                config: cfg.clone(),
                credentials: creds.clone(),
            })
            .await
            .unwrap()
        else {
            panic!("expected ProxyHealthMap");
        };
        assert_eq!(health_map.len(), 2);
        assert!(!health_map[&dead_id].ok);

        // TestProxy missing id returns Down health instead of erroring.
        let RpcValue::ProxyHealth(missing_health) = runtime
            .handle_method(RpcMethod::TestProxy {
                config: cfg.clone(),
                credentials: creds,
                id: Uuid::new_v4(),
            })
            .await
            .unwrap()
        else {
            panic!("expected ProxyHealth");
        };
        assert_eq!(missing_health.state, ProxyHealthState::Down);

        // TestProxyDraft validates proxy fields cleanly.
        let bad_draft = runtime
            .handle_method(RpcMethod::TestProxyDraft {
                proxy: Proxy {
                    id: Uuid::new_v4(),
                    name: "bad".into(),
                    kind: ProxyKind::Http,
                    host: "   ".into(),
                    port: 8080,
                    username: None,
                    credential_key: None,
                    adapter_id: None,
                    upstream_proxy_id: None,
                    dns_server_id: None,
                },
                password: Some("draft-secret".into()),
                test_url: "http://127.0.0.1:1/".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(bad_draft.code, "INVALID_PROXY_HOST");

        // Shutdown stops engine, clears credentials, and fires shutdown signal.
        let shut = runtime.handle_method(RpcMethod::Shutdown).await.unwrap();
        assert_eq!(shut, RpcValue::Ok);
        assert_eq!(
            runtime.handle_method(RpcMethod::GetStatus).await.unwrap(),
            RpcValue::Status(EngineStatus::Stopped)
        );
        assert!(runtime.credentials().is_empty());
        assert!(*shutdown_rx.borrow_and_update());
    }

    #[test]
    fn firewall_exe_path_validation_rejects_unsafe_paths() {
        assert_eq!(
            validate_firewall_exe_paths(&[
                r#" "\\?\C:/Program Files/Easy-Proxy/easy-proxy-service.exe" "#.into(),
                r"c:\program files\easy-proxy\easy-proxy-service.exe".into(),
            ])
            .unwrap(),
            vec![r"C:\Program Files\Easy-Proxy\easy-proxy-service.exe".to_string()]
        );

        assert!(validate_firewall_exe_paths(&["relative.exe".into()]).is_err());
        assert!(validate_firewall_exe_paths(&[r"C:\bad|path.exe".into()]).is_err());
        assert!(validate_firewall_exe_paths(&[r"C:\Apps\script.bat".into()]).is_err());
        assert!(validate_firewall_exe_paths(&[r"\no-drive.exe".into()]).is_err());
    }
}
