//! Shared application state bridging Tauri commands, `Config` persistence,
//! Windows Credential Manager, the privileged `pb-service` Named Pipe client,
//! and optional elevated in-process `pb_relay::Engine` fallback.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use chrono::Utc;
use dashmap::DashMap;
use pb_core::{
    AppChildGroup, Config, EngineStatus, Event, EventSink, Interceptor, ProcessTracker, Proxy,
    ProxyHealth, ProxyHealthState, UpdatePhase, UpdateProgress,
};
use pb_procinfo::{
    find_local_tcp_listener_pids_by_port, is_elevated, resolve_network_adapter, ProcessMonitor,
};
use pb_proxy::{
    test_proxy_chain as run_proxy_chain_health_check, OutboundBind, ProxyCredentials, ProxyEndpoint,
};
use pb_relay::{CredentialStore, Engine, RelayConfig};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, warn};
use uuid::Uuid;

use crate::commands::CommandError;
use crate::credentials::KeyringCredentials;

const SERVICE_CONNECT_STARTUP_TIMEOUT: Duration = Duration::from_millis(400);
const LOCAL_HEALTH_TIMEOUT: Duration = Duration::from_secs(10);
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveServiceMode {
    Service,
    Helper,
}

impl ActiveServiceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Helper => "helper",
        }
    }
}

#[cfg(windows)]
struct ActiveService {
    conn_id: u64,
    client: pb_service::PipeClient,
    mode: ActiveServiceMode,
    forwarder_task: JoinHandle<()>,
}

struct InProcessEngine {
    engine: Arc<Engine>,
    _monitor: Option<Arc<ProcessMonitor>>,
    forwarder_task: JoinHandle<()>,
    loop_guard_task: AsyncMutex<Option<JoinHandle<()>>>,
}

pub struct AppState {
    pub config_path: PathBuf,
    pub recovery_notice: Option<String>,
    pub credentials: Arc<KeyringCredentials>,
    shared_config: Arc<ArcSwap<Config>>,
    tracker: Arc<ProcessTracker>,
    pub proxy_health: Arc<DashMap<Uuid, ProxyHealth>>,
    events: EventSink,
    cached_status: Mutex<EngineStatus>,
    #[cfg(windows)]
    service_conn: Mutex<Option<ActiveService>>,
    #[cfg(windows)]
    next_conn_id: AtomicU64,
    service_status_tx: watch::Sender<(bool, Option<String>)>,
    in_process: Mutex<Option<Arc<InProcessEngine>>>,
    health_notify: Arc<Notify>,
    config_write_lock: AsyncMutex<()>,
    exiting: AtomicBool,
    shutdown_done: AsyncMutex<bool>,
}

impl AppState {
    pub fn initialize() -> Result<Arc<Self>> {
        let config_path = resolve_config_path();
        let (config, recovery_notice) = load_or_recover_config(&config_path);

        let shared_config = Arc::new(ArcSwap::from_pointee(config));
        let tracker = Arc::new(ProcessTracker::new());
        let credentials = Arc::new(KeyringCredentials);
        let (service_status_tx, _) = watch::channel((false, None));

        let state = Arc::new(Self {
            config_path,
            recovery_notice,
            credentials,
            shared_config,
            tracker,
            proxy_health: Arc::new(DashMap::new()),
            events: EventSink::new(2048),
            cached_status: Mutex::new(EngineStatus::Stopped),
            #[cfg(windows)]
            service_conn: Mutex::new(None),
            #[cfg(windows)]
            next_conn_id: AtomicU64::new(1),
            service_status_tx,
            in_process: Mutex::new(None),
            health_notify: Arc::new(Notify::new()),
            config_write_lock: AsyncMutex::new(()),
            exiting: AtomicBool::new(false),
            shutdown_done: AsyncMutex::new(false),
        });

        #[cfg(windows)]
        {
            tauri::async_runtime::block_on(async {
                let attached = match pb_service::PipeClient::connect(
                    pb_service::DEFAULT_PIPE_NAME,
                    SERVICE_CONNECT_STARTUP_TIMEOUT,
                )
                .await
                {
                    Ok(client) => match state.attach_service_client(client).await {
                        Ok(()) => {
                            info!("attached to running EasyProxyService on startup");
                            true
                        }
                        Err(err) => {
                            warn!(
                                code = %err.code,
                                "EasyProxyService pipe opened but handshake/sync failed: {}",
                                err.message
                            );
                            false
                        }
                    },
                    Err(_) => false,
                };

                if !attached && is_elevated() {
                    if let Err(err) = state.ensure_in_process_engine() {
                        warn!("failed to initialize elevated in-process engine fallback: {err:#}");
                    }
                }
            });
        }

        #[cfg(not(windows))]
        if is_elevated() {
            tauri::async_runtime::block_on(async {
                if let Err(err) = state.ensure_in_process_engine() {
                    warn!("failed to initialize elevated in-process engine fallback: {err:#}");
                }
            });
        }

        Ok(state)
    }

    pub fn current_config(&self) -> Arc<Config> {
        self.shared_config.load_full()
    }

    pub fn status(&self) -> EngineStatus {
        self.cached_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn subscribe_service_status(&self) -> watch::Receiver<(bool, Option<String>)> {
        self.service_status_tx.subscribe()
    }

    pub fn is_service_connected(&self) -> bool {
        #[cfg(windows)]
        {
            let guard = self.service_conn.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().is_some_and(|svc| svc.client.is_connected())
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    pub fn service_mode_string(&self) -> Option<String> {
        #[cfg(windows)]
        {
            let guard = self.service_conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(svc) = guard.as_ref() {
                if svc.client.is_connected() {
                    return Some(svc.mode.as_str().to_string());
                }
            }
        }
        if self
            .in_process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
            || is_elevated()
        {
            return Some("in_process".to_string());
        }
        None
    }

    pub fn can_control_engine(&self) -> bool {
        self.is_service_connected() || is_elevated()
    }

    pub fn begin_exit(&self) -> bool {
        !self.exiting.swap(true, Ordering::SeqCst)
    }

    fn set_cached_status(&self, status: EngineStatus) {
        *self.cached_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }

    fn handle_incoming_event(&self, ev: Event) {
        match &ev {
            Event::EngineState(status) => {
                self.set_cached_status(status.clone());
            }
            Event::ProxyHealth { id, health }
                if self.current_config().proxies.iter().any(|p| p.id == *id) =>
            {
                self.proxy_health.insert(*id, health.clone());
            }
            _ => {}
        }
        self.events.emit(ev);
    }

    fn collect_credentials_map(&self, cfg: &Config) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for proxy in &cfg.proxies {
            if let Some(key) = proxy.credential_key.as_deref() {
                if let Some(pw) = self.credentials.get_password(key) {
                    map.insert(key.to_string(), pw);
                }
            }
        }
        map
    }

    #[cfg(windows)]
    fn active_pipe(&self) -> Option<(u64, pb_service::PipeClient, ActiveServiceMode)> {
        let guard = self.service_conn.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|svc| {
            if svc.client.is_connected() {
                Some((svc.conn_id, svc.client.clone(), svc.mode))
            } else {
                None
            }
        })
    }

    #[cfg(windows)]
    pub async fn attach_service_client(
        self: &Arc<Self>,
        client: pb_service::PipeClient,
    ) -> Result<(), CommandError> {
        let info = client.hello().await.map_err(map_client_error)?;
        let cfg = self.current_config();
        let creds = self.collect_credentials_map(&cfg);
        let status = client
            .apply_config((*cfg).clone(), creds)
            .await
            .map_err(map_client_error)?;

        let mode = match info.service_mode {
            pb_service::ServiceMode::Helper => ActiveServiceMode::Helper,
            pb_service::ServiceMode::Service | pb_service::ServiceMode::Standalone => {
                ActiveServiceMode::Service
            }
        };

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let mut rx = client.subscribe();
        let client_watch = client.clone();
        let weak_state = Arc::downgrade(self);
        let forwarder_task = tokio::spawn(async move {
            let mut conn_check = tokio::time::interval(Duration::from_millis(400));
            loop {
                tokio::select! {
                    res = rx.recv() => {
                        let Some(state) = weak_state.upgrade() else { break; };
                        match res {
                            Ok(ev) => state.handle_incoming_event(ev),
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(skipped, "service pipe event receiver lagged; dropped events");
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                state.handle_service_disconnected(conn_id);
                                break;
                            }
                        }
                    }
                    _ = conn_check.tick() => {
                        if !client_watch.is_connected() {
                            if let Some(state) = weak_state.upgrade() {
                                state.handle_service_disconnected(conn_id);
                            }
                            break;
                        }
                    }
                }
            }
        });

        {
            let mut guard = self.service_conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = guard.take() {
                old.forwarder_task.abort();
            }
            *guard = Some(ActiveService {
                conn_id,
                client,
                mode,
                forwarder_task,
            });
        }

        self.set_cached_status(status.clone());
        let _ = self
            .service_status_tx
            .send((true, Some(mode.as_str().to_string())));
        self.events.emit(Event::EngineState(status));
        Ok(())
    }

    #[cfg(windows)]
    fn handle_service_disconnected(&self, expected_conn_id: u64) {
        let removed = {
            let mut guard = self.service_conn.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .as_ref()
                .is_some_and(|s| s.conn_id == expected_conn_id)
            {
                guard.take()
            } else {
                None
            }
        };
        let Some(svc) = removed else {
            return;
        };
        svc.forwarder_task.abort();
        self.set_cached_status(EngineStatus::Stopped);
        let _ = self
            .service_status_tx
            .send((false, self.service_mode_string()));
        self.events.emit(Event::EngineState(EngineStatus::Stopped));
        if !self.exiting.load(Ordering::Acquire) {
            warn!(
                mode = svc.mode.as_str(),
                "privileged service pipe disconnected"
            );
            self.events.emit(Event::Warning(
                "Privileged service disconnected.".to_string(),
            ));
        }
    }

    fn in_process_engine(&self) -> Option<Arc<InProcessEngine>> {
        self.in_process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn ensure_in_process_engine(self: &Arc<Self>) -> Result<Arc<InProcessEngine>> {
        self.ensure_in_process_engine_with_monitor(true)
    }

    fn ensure_in_process_engine_with_monitor(
        self: &Arc<Self>,
        enable_monitor: bool,
    ) -> Result<Arc<InProcessEngine>> {
        if let Some(existing) = self.in_process_engine() {
            return Ok(existing);
        }

        let monitor = if enable_monitor {
            match ProcessMonitor::start(Arc::clone(&self.tracker)) {
                Ok(mon) => Some(Arc::new(mon)),
                Err(err) => {
                    warn!("ProcessMonitor failed to start: {err}");
                    None
                }
            }
        } else {
            None
        };

        let interceptor: Arc<dyn Interceptor> = build_platform_interceptor(
            Arc::clone(&self.shared_config),
            Arc::clone(&self.tracker),
            monitor.clone(),
        );

        let engine = Arc::new(Engine::with_shared_state(
            Arc::clone(&self.shared_config),
            Arc::clone(&self.tracker),
            interceptor,
            Arc::clone(&self.credentials) as Arc<dyn CredentialStore>,
            RelayConfig::default(),
        )?);

        let mut rx = engine.subscribe();
        let weak_state = Arc::downgrade(self);
        let forwarder_task = spawn_background(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let Some(state) = weak_state.upgrade() {
                            state.handle_incoming_event(ev);
                        } else {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "in-process engine event receiver lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let holder = Arc::new(InProcessEngine {
            engine,
            _monitor: monitor,
            forwarder_task,
            loop_guard_task: AsyncMutex::new(None),
        });

        {
            let mut guard = self.in_process.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.as_ref() {
                holder.forwarder_task.abort();
                return Ok(Arc::clone(existing));
            }
            *guard = Some(Arc::clone(&holder));
        }

        let _ = self
            .service_status_tx
            .send((self.is_service_connected(), self.service_mode_string()));
        Ok(holder)
    }

    /// Atomically validates, saves to disk, applies live to the connected service
    /// (or in-process engine), and refreshes loop-guard PIDs.
    pub async fn update_config<F>(&self, mutate: F) -> Result<Config>
    where
        F: FnOnce(&mut Config) -> Result<()>,
    {
        let cfg = {
            let _guard = self.config_write_lock.lock().await;
            let mut cfg = (*self.current_config()).clone();
            mutate(&mut cfg)?;
            cfg.validate()?;
            cfg.save_atomic(&self.config_path)?;
            self.shared_config.store(Arc::new(cfg.clone()));
            self.prune_proxy_health(&cfg);
            self.health_notify.notify_one();
            cfg
        };
        self.sync_applied_config(&cfg).await?;
        Ok(cfg)
    }

    pub async fn replace_config(&self, cfg: Config) -> Result<Config> {
        {
            let _guard = self.config_write_lock.lock().await;
            cfg.validate()?;
            cfg.save_atomic(&self.config_path)?;
            self.shared_config.store(Arc::new(cfg.clone()));
            self.prune_proxy_health(&cfg);
            self.health_notify.notify_one();
        }
        self.sync_applied_config(&cfg).await?;
        Ok(cfg)
    }

    async fn sync_applied_config(&self, cfg: &Config) -> Result<()> {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            let creds = self.collect_credentials_map(cfg);
            match client.apply_config(cfg.clone(), creds).await {
                Ok(status) => {
                    self.set_cached_status(status);
                    return Ok(());
                }
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                    return Ok(());
                }
                Err(err) => return Err(anyhow::anyhow!("{err}")),
            }
        }

        if let Some(in_proc) = self.in_process_engine() {
            in_proc.engine.apply_config(cfg.clone())?;
            refresh_loop_guard_for_engine(&in_proc.engine, cfg);
        }
        Ok(())
    }

    fn prune_proxy_health(&self, cfg: &Config) {
        let valid: HashSet<Uuid> = cfg.proxies.iter().map(|p| p.id).collect();
        self.proxy_health.retain(|id, _| valid.contains(id));
    }

    /// Tests one proxy via the connected service or local `pb-proxy`, caches the latest health result, and returns it.
    pub async fn test_proxy(&self, id: Uuid) -> ProxyHealth {
        let cfg = self.current_config();

        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            let creds = self.collect_credentials_map(&cfg);
            match client.test_proxy((*cfg).clone(), creds, id).await {
                Ok(health) => {
                    if cfg.proxies.iter().any(|p| p.id == id) {
                        self.proxy_health.insert(id, health.clone());
                    }
                    return health;
                }
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                }
                Err(err) => {
                    return ProxyHealth {
                        state: ProxyHealthState::Down,
                        ok: false,
                        latency_ms: None,
                        error: Some(err.to_string()),
                        checked_at: Utc::now(),
                    };
                }
            }
        }

        self.test_proxy_local(&cfg, id).await
    }

    /// Tests one configured DNS server (via the connected service or locally) and returns its health.
    pub async fn test_dns_server(&self, id: Uuid) -> pb_core::DnsHealth {
        let cfg = self.current_config();

        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            let creds = self.collect_credentials_map(&cfg);
            match client.test_dns_server((*cfg).clone(), creds, id).await {
                Ok(health) => return health,
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                }
                Err(err) => {
                    return pb_core::DnsHealth {
                        ok: false,
                        latency_ms: None,
                        resolved_ip: None,
                        error: Some(err.to_string()),
                        checked_at: Utc::now(),
                    };
                }
            }
        }

        match cfg.dns_servers.iter().find(|d| d.id == id) {
            Some(server) => {
                pb_relay::test_dns_server(
                    server,
                    "example.com",
                    &cfg,
                    self.credentials.as_ref(),
                    LOCAL_HEALTH_TIMEOUT,
                )
                .await
            }
            None => pb_core::DnsHealth {
                ok: false,
                latency_ms: None,
                resolved_ip: None,
                error: Some(format!("DNS server {id} not found")),
                checked_at: Utc::now(),
            },
        }
    }

    pub async fn get_hotspot_status(&self) -> pb_core::HotspotStatus {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client.get_hotspot_status().await {
                Ok(st) => return st,
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                }
                Err(err) => {
                    return pb_core::HotspotStatus {
                        supported: false,
                        active: false,
                        error: Some(err.to_string()),
                        ..pb_core::HotspotStatus::default()
                    };
                }
            }
        }
        pb_core::HotspotStatus {
            supported: false,
            active: false,
            error: Some("Privileged service is not running.".into()),
            ..pb_core::HotspotStatus::default()
        }
    }

    pub async fn start_hotspot(
        &self,
        config: pb_core::HotspotConfig,
        passphrase: Option<String>,
    ) -> Result<pb_core::HotspotStatus, String> {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            return match client.start_hotspot(config, passphrase).await {
                Ok(st) => Ok(st),
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                    Err("Connection to privileged service was lost.".into())
                }
                Err(err) => Err(err.to_string()),
            };
        }
        Err("Privileged service is required to start Mobile Hotspot.".into())
    }

    pub async fn stop_hotspot(&self) -> Result<pb_core::HotspotStatus, String> {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            return match client.stop_hotspot().await {
                Ok(st) => Ok(st),
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                    Err("Connection to privileged service was lost.".into())
                }
                Err(err) => Err(err.to_string()),
            };
        }
        Err("Privileged service is required to stop Mobile Hotspot.".into())
    }

    async fn test_proxy_local(&self, cfg: &Config, id: Uuid) -> ProxyHealth {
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
            Ok(chain) => {
                run_proxy_chain_health_check(&chain, &cfg.settings.test_url, LOCAL_HEALTH_TIMEOUT)
                    .await
            }
            Err(err) => ProxyHealth {
                state: ProxyHealthState::Down,
                ok: false,
                latency_ms: None,
                error: Some(err),
                checked_at: Utc::now(),
            },
        };
        if self
            .current_config()
            .proxies
            .iter()
            .any(|existing| existing.id == id)
        {
            self.proxy_health.insert(id, health.clone());
        }
        self.events.emit(Event::ProxyHealth {
            id,
            health: health.clone(),
        });
        health
    }

    /// Snapshot of cached proxy health results keyed by proxy UUID.
    pub fn proxy_health_map(&self) -> HashMap<Uuid, ProxyHealth> {
        self.proxy_health
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }

    /// Tests all configured proxies with bounded concurrency (<= 4), updating the cache
    /// and emitting `easy-proxy://proxy-health` for each proxy.
    pub async fn test_all_proxies(self: &Arc<Self>) -> HashMap<Uuid, ProxyHealth> {
        let cfg = self.current_config();
        self.prune_proxy_health(&cfg);
        if cfg.proxies.is_empty() {
            return HashMap::new();
        }

        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            let creds = self.collect_credentials_map(&cfg);
            match client.test_all_proxies((*cfg).clone(), creds).await {
                Ok(map) => {
                    for (id, health) in &map {
                        if cfg.proxies.iter().any(|p| p.id == *id) {
                            self.proxy_health.insert(*id, health.clone());
                        }
                    }
                    return map;
                }
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                }
                Err(err) => {
                    warn!("service test_all_proxies failed, falling back locally: {err}");
                }
            }
        }

        let ids: Vec<Uuid> = cfg.proxies.iter().map(|p| p.id).collect();
        let sem = Arc::new(Semaphore::new(4));
        let mut join_set = JoinSet::new();
        for id in ids {
            let state = Arc::clone(self);
            let cfg_ref = Arc::clone(&cfg);
            let sem_ref = Arc::clone(&sem);
            join_set.spawn(async move {
                let Ok(_permit) = sem_ref.acquire_owned().await else {
                    return None;
                };
                let health = state.test_proxy_local(&cfg_ref, id).await;
                Some((id, health))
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

    pub async fn test_proxy_draft(
        &self,
        proxy: Proxy,
        password: Option<String>,
        test_url: String,
    ) -> Result<ProxyHealth, CommandError> {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client
                .test_proxy_draft(proxy.clone(), password.clone(), test_url.clone())
                .await
            {
                Ok(health) => return Ok(health),
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                }
                Err(err) => return Err(map_client_error(err)),
            }
        }

        let ep = match build_proxy_endpoint(&proxy, password, self.credentials.as_ref()) {
            Ok(ep) => ep,
            Err(err) => {
                return Ok(ProxyHealth {
                    state: ProxyHealthState::Down,
                    ok: false,
                    latency_ms: None,
                    error: Some(err),
                    checked_at: Utc::now(),
                });
            }
        };
        Ok(
            run_proxy_chain_health_check(
                std::slice::from_ref(&ep),
                &test_url,
                LOCAL_HEALTH_TIMEOUT,
            )
            .await,
        )
    }

    pub async fn get_children_tree(&self) -> Vec<AppChildGroup> {
        let cfg = self.current_config();

        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client.get_children_tree((*cfg).clone()).await {
                Ok(groups) => return groups,
                Err(err) if is_disconnect_client_error(&err) => {
                    self.handle_service_disconnected(conn_id);
                }
                Err(err) => {
                    warn!("service get_children_tree failed, returning local snapshot: {err}");
                }
            }
        }

        if let Some(in_proc) = self.in_process_engine() {
            return in_proc.engine.process_tracker().child_tree_snapshot(&cfg);
        }

        self.tracker.child_tree_snapshot(&cfg)
    }

    /// Periodic background health check loop: waits ~5s after launch, then tests all
    /// configured proxies every `health_check_interval_secs` when `> 0`.
    pub async fn run_health_check_loop(self: Arc<Self>) {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut last_run: Option<tokio::time::Instant> = None;

        loop {
            let cfg = self.current_config();
            let interval_secs = cfg.settings.health_check_interval_secs;
            if interval_secs == 0 || cfg.proxies.is_empty() {
                self.health_notify.notified().await;
                continue;
            }

            let interval = Duration::from_secs(u64::from(interval_secs));
            let due = match last_run {
                None => true,
                Some(prev) => prev.elapsed() >= interval,
            };

            if due {
                let _ = self.test_all_proxies().await;
                last_run = Some(tokio::time::Instant::now());
                continue;
            }

            let remaining = match last_run {
                Some(prev) => interval.saturating_sub(prev.elapsed()),
                None => Duration::ZERO,
            };
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {}
                _ = self.health_notify.notified() => {}
            }
        }
    }

    pub async fn start_engine(self: &Arc<Self>) -> Result<EngineStatus, CommandError> {
        let cfg = self.current_config();

        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            let creds = self.collect_credentials_map(&cfg);
            match client.start_engine((*cfg).clone(), creds).await {
                Ok(status) => {
                    self.set_cached_status(status.clone());
                    return Ok(status);
                }
                Err(err) => {
                    if is_disconnect_client_error(&err) {
                        self.handle_service_disconnected(conn_id);
                    }
                    return Err(map_client_error(err));
                }
            }
        }

        if !is_elevated() && self.in_process_engine().is_none() {
            return Err(CommandError::new(
                "NOT_ELEVATED",
                "Privileged service is not connected and Administrator privileges are required to start packet interception.",
            ));
        }

        let in_proc = self
            .ensure_in_process_engine()
            .map_err(CommandError::from)?;
        refresh_loop_guard_for_engine(&in_proc.engine, &cfg);
        in_proc.engine.start().await.map_err(CommandError::from)?;

        let mut lg_guard = in_proc.loop_guard_task.lock().await;
        if let Some(old) = lg_guard.take() {
            old.abort();
        }
        let engine_ref = Arc::clone(&in_proc.engine);
        *lg_guard = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            loop {
                ticker.tick().await;
                let cfg = engine_ref.current_config();
                refresh_loop_guard_for_engine(&engine_ref, &cfg);
            }
        }));

        let status = in_proc.engine.status();
        self.set_cached_status(status.clone());
        Ok(status)
    }

    pub async fn stop_engine(&self) -> Result<EngineStatus, CommandError> {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client.stop_engine().await {
                Ok(status) => {
                    self.set_cached_status(status.clone());
                    return Ok(status);
                }
                Err(err) => {
                    if is_disconnect_client_error(&err) {
                        self.handle_service_disconnected(conn_id);
                        return Ok(EngineStatus::Stopped);
                    }
                    return Err(map_client_error(err));
                }
            }
        }

        if let Some(in_proc) = self.in_process_engine() {
            {
                let mut lg_guard = in_proc.loop_guard_task.lock().await;
                if let Some(handle) = lg_guard.take() {
                    handle.abort();
                }
            }
            in_proc.engine.stop().await.map_err(CommandError::from)?;
            let status = in_proc.engine.status();
            self.set_cached_status(status.clone());
            return Ok(status);
        }

        self.set_cached_status(EngineStatus::Stopped);
        Ok(EngineStatus::Stopped)
    }

    #[cfg(windows)]
    pub async fn ensure_firewall_rule(&self) -> Result<(), CommandError> {
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client.ensure_firewall_rule(Vec::new()).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if is_disconnect_client_error(&err) {
                        self.handle_service_disconnected(conn_id);
                    }
                    return Err(map_client_error(err));
                }
            }
        }

        tokio::task::spawn_blocking(crate::commands::ensure_firewall_rule_impl)
            .await
            .map_err(|e| CommandError::new("FIREWALL_RULE_FAILED", e.to_string()))?
    }

    #[cfg(not(windows))]
    pub async fn ensure_firewall_rule(&self) -> Result<(), CommandError> {
        Err(CommandError::new(
            "UNSUPPORTED_OS",
            "Windows Firewall rules are only supported on Windows.",
        ))
    }

    pub async fn check_for_update(&self) -> Result<pb_service::UpdateInfo, CommandError> {
        #[cfg(windows)]
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client.check_for_update(APP_VERSION.to_string()).await {
                Ok(info) => return Ok(info),
                Err(pb_service::ClientError::Rpc(ref rpc)) if rpc.code == "INVALID_FRAME" => {
                    // Connected to an older EasyProxyService build that predates updater RPCs.
                    warn!("connected EasyProxyService does not support CheckForUpdate RPC yet; falling back to local check");
                }
                Err(err) => {
                    if is_disconnect_client_error(&err) {
                        self.handle_service_disconnected(conn_id);
                    } else {
                        return Err(map_client_error(err));
                    }
                }
            }
        }

        pb_service::updater::check_for_update(APP_VERSION, is_elevated())
            .await
            .map_err(|e| CommandError::new(e.code(), e.to_string()))
    }

    #[cfg(windows)]
    pub async fn install_update(
        self: &Arc<Self>,
        expected_version: Option<String>,
    ) -> Result<pb_service::UpdateInstallResult, CommandError> {
        // 1. Preferred path: silent, zero-UAC upgrade executed by connected EasyProxyService/helper.
        if let Some((conn_id, client, _mode)) = self.active_pipe() {
            match client
                .install_update(APP_VERSION.to_string(), expected_version.clone())
                .await
            {
                Ok(res) => {
                    spawn_user_session_relauncher(res.installer_pid);
                    return Ok(res);
                }
                Err(pb_service::ClientError::Rpc(ref rpc)) if rpc.code == "INVALID_FRAME" => {
                    warn!("connected EasyProxyService does not support InstallUpdate RPC yet; falling back to local UAC installer");
                }
                Err(err) => {
                    if is_disconnect_client_error(&err) {
                        self.handle_service_disconnected(conn_id);
                    }
                    return Err(map_client_error(err));
                }
            }
        }

        // 2. Local download + strict Minisign verification (emits live progress to UI).
        let events = self.events.clone();
        let verified = pb_service::updater::download_and_verify_update(
            APP_VERSION,
            expected_version.as_deref(),
            move |progress| events.emit(Event::UpdateProgress(progress)),
        )
        .await
        .map_err(|e| CommandError::new(e.code(), e.to_string()))?;

        let version = verified.version.clone();
        let total_bytes = verified.bytes.len() as u64;
        self.events.emit(Event::UpdateProgress(UpdateProgress {
            phase: UpdatePhase::Staging,
            version: Some(version.clone()),
            downloaded_bytes: total_bytes,
            total_bytes: Some(total_bytes),
        }));

        if is_elevated() {
            // Running elevated in-process: stage into SYSTEM/Admin-locked directory and run silently without extra UAC.
            let stage_ver = version.clone();
            let stage_bytes = verified.bytes;
            let staged_path = tokio::task::spawn_blocking(move || {
                pb_service::updater::stage_verified_installer_privileged(&stage_ver, &stage_bytes)
            })
            .await
            .map_err(|e| CommandError::new("UPDATE_STAGE_FAILED", e.to_string()))?
            .map_err(|e| CommandError::new(e.code(), e.to_string()))?;

            if let Err(err) = self.stop_engine().await {
                warn!(error = %err, "failed to stop in-process engine before update; proceeding");
            }

            self.events.emit(Event::UpdateProgress(UpdateProgress {
                phase: UpdatePhase::LaunchingInstaller,
                version: Some(version.clone()),
                downloaded_bytes: total_bytes,
                total_bytes: Some(total_bytes),
            }));

            let pid = tokio::task::spawn_blocking(move || {
                pb_service::updater::launch_staged_installer_silent(&staged_path)
            })
            .await
            .map_err(|e| CommandError::new("UPDATE_INSTALL_FAILED", e.to_string()))?
            .map_err(|e| CommandError::new(e.code(), e.to_string()))?;

            spawn_user_session_relauncher(Some(pid));
            return Ok(pb_service::UpdateInstallResult {
                version,
                silent: true,
                installer_pid: Some(pid),
            });
        }

        // 3. Fallback when non-elevated and no capable service is connected: single UAC prompt with `/S /UPDATE /R`.
        let stage_ver = version.clone();
        let stage_bytes = verified.bytes;
        let staged_path = tokio::task::spawn_blocking(move || {
            pb_service::updater::stage_verified_installer_user(&stage_ver, &stage_bytes)
        })
        .await
        .map_err(|e| CommandError::new("UPDATE_STAGE_FAILED", e.to_string()))?
        .map_err(|e| CommandError::new(e.code(), e.to_string()))?;

        self.events.emit(Event::UpdateProgress(UpdateProgress {
            phase: UpdatePhase::LaunchingInstaller,
            version: Some(version.clone()),
            downloaded_bytes: total_bytes,
            total_bytes: Some(total_bytes),
        }));

        crate::commands::launch_elevated_with_args(&staged_path, Some("/S /UPDATE /R"), true)?;
        Ok(pb_service::UpdateInstallResult {
            version,
            silent: false,
            installer_pid: None,
        })
    }

    #[cfg(not(windows))]
    pub async fn install_update(
        self: &Arc<Self>,
        _expected_version: Option<String>,
    ) -> Result<pb_service::UpdateInstallResult, CommandError> {
        Err(CommandError::new(
            "UNSUPPORTED_OS",
            "Automatic installer upgrades are only supported on Windows.",
        ))
    }

    /// Cleanly tears down engine / helper process on application exit (idempotent).
    pub async fn shutdown_on_exit(&self) {
        let mut done = self.shutdown_done.lock().await;
        if *done {
            return;
        }
        *done = true;
        self.exiting.store(true, Ordering::Release);

        #[cfg(windows)]
        {
            let active = {
                let mut guard = self.service_conn.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(svc) = active {
                svc.forwarder_task.abort();
                match svc.mode {
                    ActiveServiceMode::Helper => {
                        let _ = tokio::time::timeout(Duration::from_secs(3), svc.client.shutdown())
                            .await;
                    }
                    ActiveServiceMode::Service => {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(3), svc.client.stop_engine())
                                .await;
                    }
                }
                let _ = self.service_status_tx.send((false, None));
            }
        }

        if let Some(in_proc) = self.in_process_engine() {
            {
                let mut lg_guard = in_proc.loop_guard_task.lock().await;
                if let Some(handle) = lg_guard.take() {
                    handle.abort();
                }
            }
            let _ = in_proc.engine.stop().await;
        }
        self.set_cached_status(EngineStatus::Stopped);
    }
}

impl Drop for InProcessEngine {
    fn drop(&mut self) {
        self.forwarder_task.abort();
        if let Ok(mut lg) = self.loop_guard_task.try_lock() {
            if let Some(handle) = lg.take() {
                handle.abort();
            }
        }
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
    engine.rule_engine().set_local_proxy_bindings(bindings);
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

#[cfg(windows)]
fn spawn_user_session_relauncher(installer_pid: Option<u32>) {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows::Win32::System::Threading::{CREATE_NO_WINDOW, DETACHED_PROCESS};

    let Ok(exe_path) = crate::sysutil::current_exe_clean() else {
        return;
    };
    let escaped_exe = exe_path.replace('\'', "''");
    let wait_snippet = match installer_pid {
        Some(pid) => format!(
            "$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; if ($p) {{ $p.WaitForExit(120000) | Out-Null }}"
        ),
        None => "Start-Sleep -Seconds 5".to_string(),
    };
    let script = format!(
        "{wait_snippet}; Start-Sleep -Milliseconds 1200; if (Test-Path -LiteralPath '{escaped_exe}') {{ Start-Process -FilePath '{escaped_exe}' }}"
    );

    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let ps_exe = sys_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");

    let mut cmd = Command::new(ps_exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        &script,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .creation_flags(CREATE_NO_WINDOW.0 | DETACHED_PROCESS.0);
    if let Err(err) = cmd.spawn() {
        warn!("failed to spawn post-update GUI relauncher: {err}");
    }
}

fn spawn_background<F>(fut: F) -> JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.spawn(fut),
        Err(_) => tauri::async_runtime::handle().inner().spawn(fut),
    }
}

#[cfg(windows)]
fn is_disconnect_client_error(err: &pb_service::ClientError) -> bool {
    match err {
        pb_service::ClientError::Disconnected | pb_service::ClientError::Io(_) => true,
        pb_service::ClientError::Rpc(rpc) => rpc.code == "PIPE_DISCONNECTED",
        _ => false,
    }
}

#[cfg(windows)]
pub(crate) fn map_client_error(err: pb_service::ClientError) -> CommandError {
    match err {
        pb_service::ClientError::Rpc(rpc) => CommandError::new(rpc.code, rpc.message),
        pb_service::ClientError::Disconnected => CommandError::new(
            "PIPE_DISCONNECTED",
            "Connection to the privileged service was lost.",
        ),
        pb_service::ClientError::ConnectTimeout { .. } => {
            CommandError::new("SERVICE_CONNECT_TIMEOUT", err.to_string())
        }
        pb_service::ClientError::Timeout { .. } => {
            CommandError::new("SERVICE_TIMEOUT", err.to_string())
        }
        pb_service::ClientError::Io(e) => CommandError::new("PIPE_DISCONNECTED", e.to_string()),
        pb_service::ClientError::Protocol(e) => CommandError::new("PROTOCOL_ERROR", e.to_string()),
        pb_service::ClientError::UnexpectedResponse { .. } => {
            CommandError::new("PROTOCOL_ERROR", err.to_string())
        }
    }
}

fn resolve_config_path() -> PathBuf {
    if let Some(p) = Config::default_path() {
        return p;
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("config.json")))
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

fn load_or_recover_config(path: &Path) -> (Config, Option<String>) {
    if !path.exists() {
        if let Some(legacy_dirs) = directories::ProjectDirs::from("", "", "AppRoute") {
            let legacy_path = legacy_dirs.config_dir().join("config.json");
            if legacy_path.exists() {
                if let Ok(cfg) = Config::load(&legacy_path) {
                    if let Err(err) = cfg.save_atomic(path) {
                        warn!(path = %path.display(), "failed to migrate legacy config: {err}");
                    } else {
                        info!(from = %legacy_path.display(), to = %path.display(), "migrated legacy AppRoute config to Easy-Proxy");
                        return (cfg, None);
                    }
                }
            }
        }
        let cfg = Config::default();
        if let Err(err) = cfg.save_atomic(path) {
            warn!(path = %path.display(), "failed to save initial default config: {err}");
        }
        return (cfg, None);
    }

    match Config::load(path) {
        Ok(cfg) => {
            info!(path = %path.display(), apps = cfg.apps.len(), proxies = cfg.proxies.len(), "loaded config");
            (cfg, None)
        }
        Err(err) => {
            warn!(path = %path.display(), "config load failed: {err}; attempting .bak recovery");
            let bak = path.with_extension("json.bak");
            if bak.exists() {
                if let Ok(cfg) = Config::load(&bak) {
                    let _ = cfg.save_atomic(path);
                    return (cfg, Some("CONFIG_RECOVERED_FROM_BACKUP".to_string()));
                }
            }
            let cfg = Config::default();
            (cfg, Some("CONFIG_CORRUPT_RESET".to_string()))
        }
    }
}

#[cfg(windows)]
fn build_platform_interceptor(
    config: Arc<ArcSwap<Config>>,
    tracker: Arc<ProcessTracker>,
    monitor: Option<Arc<ProcessMonitor>>,
) -> Arc<dyn Interceptor> {
    use pb_intercept::{WinDivertConfig, WinDivertInterceptor};
    Arc::new(WinDivertInterceptor::new(
        WinDivertConfig::default(),
        config,
        tracker,
        monitor,
    ))
}

#[cfg(not(windows))]
fn build_platform_interceptor(
    _config: Arc<ArcSwap<Config>>,
    _tracker: Arc<ProcessTracker>,
    _monitor: Option<Arc<ProcessMonitor>>,
) -> Arc<dyn Interceptor> {
    Arc::new(pb_intercept::MockInterceptor::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::{Event, Proxy, ProxyHealthState, ProxyKind};

    fn test_state(dir: &Path, cfg: Config) -> Arc<AppState> {
        let config_path = dir.join("config.json");
        cfg.save_atomic(&config_path).unwrap();
        let shared_config = Arc::new(ArcSwap::from_pointee(cfg));
        let tracker = Arc::new(ProcessTracker::new());
        let credentials = Arc::new(KeyringCredentials);
        let interceptor: Arc<dyn Interceptor> = Arc::new(pb_intercept::MockInterceptor::new());
        let engine = Arc::new(
            Engine::with_shared_state(
                Arc::clone(&shared_config),
                Arc::clone(&tracker),
                interceptor,
                Arc::clone(&credentials) as Arc<dyn CredentialStore>,
                RelayConfig::default(),
            )
            .unwrap(),
        );
        let (service_status_tx, _) = watch::channel((false, None));
        let events = EventSink::new(2048);

        let mut rx = engine.subscribe();
        let events_clone = events.clone();
        let forwarder_task = tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                events_clone.emit(ev);
            }
        });

        let holder = Arc::new(InProcessEngine {
            engine,
            _monitor: None,
            forwarder_task,
            loop_guard_task: AsyncMutex::new(None),
        });

        Arc::new(AppState {
            config_path,
            recovery_notice: None,
            credentials,
            shared_config,
            tracker,
            proxy_health: Arc::new(DashMap::new()),
            events,
            cached_status: Mutex::new(EngineStatus::Stopped),
            #[cfg(windows)]
            service_conn: Mutex::new(None),
            #[cfg(windows)]
            next_conn_id: AtomicU64::new(1),
            service_status_tx,
            in_process: Mutex::new(Some(holder)),
            health_notify: Arc::new(Notify::new()),
            config_write_lock: AsyncMutex::new(()),
            exiting: AtomicBool::new(false),
            shutdown_done: AsyncMutex::new(false),
        })
    }

    #[tokio::test]
    async fn test_all_proxies_updates_cache_emits_events_and_prunes_on_replace() {
        let dir = std::env::temp_dir().join(format!("approute_state_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Bind a local listener that immediately drops accepted sockets so health checks
        // fail deterministically in milliseconds without network access or 2s RST delays.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let mut cfg = Config::default();
        let mut ids = Vec::new();
        for i in 0..5 {
            let id = Uuid::new_v4();
            ids.push(id);
            cfg.proxies.push(Proxy {
                id,
                name: format!("p{i}"),
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port,
                username: None,
                credential_key: None,
                adapter_id: None,
                upstream_proxy_id: None,
                dns_server_id: None,
            });
        }

        let state = test_state(&dir, cfg);
        let mut rx = state.subscribe();

        let results = state.test_all_proxies().await;
        assert_eq!(results.len(), 5);
        for id in &ids {
            let h = results.get(id).expect("proxy health missing from result");
            assert_eq!(h.state, ProxyHealthState::Down);
            assert!(!h.ok);
        }

        let cached = state.proxy_health_map();
        assert_eq!(cached.len(), 5);

        let mut emitted = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, Event::ProxyHealth { .. }) {
                emitted += 1;
            }
        }
        assert_eq!(emitted, 5);

        // Replacing config with only the first proxy prunes stale cache entries.
        let mut trimmed = (*state.current_config()).clone();
        trimmed.proxies.truncate(1);
        state.replace_config(trimmed).await.unwrap();
        let after_prune = state.proxy_health_map();
        assert_eq!(after_prune.len(), 1);
        assert!(after_prune.contains_key(&ids[0]));

        accept_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn app_state_pipe_client_forwards_rpcs_events_and_handles_disconnect() {
        let dir = std::env::temp_dir().join(format!("approute_pipe_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let cfg = Config::default();
        cfg.save_atomic(&config_path).unwrap();

        let (service_rt, _mock) = pb_service::ServiceRuntime::with_mock(
            Config::default(),
            pb_service::ServiceMode::Helper,
        )
        .unwrap();
        let service_rt = Arc::new(service_rt);
        let pipe_name = format!(r"\\.\pipe\EasyProxyDesktopStateTest_{}", Uuid::new_v4());
        let server = pb_service::PipeServer::bind(
            Arc::clone(&service_rt),
            pb_service::PipeServerConfig {
                pipe_name: pipe_name.clone(),
                allowed_sid: Some(pb_service::current_user_sid_string().unwrap()),
                exit_on_disconnect: false,
                disconnect_grace: Duration::from_secs(1),
            },
        )
        .unwrap();

        let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn(async move { server.serve(srv_stop_rx).await });

        let (service_status_tx, _) = watch::channel((false, None));
        let state = Arc::new(AppState {
            config_path,
            recovery_notice: None,
            credentials: Arc::new(KeyringCredentials),
            shared_config: Arc::new(ArcSwap::from_pointee(cfg)),
            tracker: Arc::new(ProcessTracker::new()),
            proxy_health: Arc::new(DashMap::new()),
            events: EventSink::new(256),
            cached_status: Mutex::new(EngineStatus::Stopped),
            service_conn: Mutex::new(None),
            next_conn_id: AtomicU64::new(1),
            service_status_tx,
            in_process: Mutex::new(None),
            health_notify: Arc::new(Notify::new()),
            config_write_lock: AsyncMutex::new(()),
            exiting: AtomicBool::new(false),
            shutdown_done: AsyncMutex::new(false),
        });

        let client = pb_service::PipeClient::connect(&pipe_name, Duration::from_secs(3))
            .await
            .unwrap();
        state.attach_service_client(client).await.unwrap();

        assert!(state.is_service_connected());
        assert_eq!(state.service_mode_string().as_deref(), Some("helper"));
        assert!(state.can_control_engine());

        let status = state.start_engine().await.unwrap();
        assert_eq!(status, EngineStatus::Running);
        assert_eq!(state.status(), EngineStatus::Running);
        assert_eq!(service_rt.engine().status(), EngineStatus::Running);

        // Config update syncs across the pipe to ServiceRuntime.
        let updated = state
            .update_config(|c| {
                c.settings.proxy_lan = true;
                Ok(())
            })
            .await
            .unwrap();
        assert!(updated.settings.proxy_lan);
        assert!(service_rt.shared_config().load().settings.proxy_lan);

        let _tree = state.get_children_tree().await;
        let stopped = state.stop_engine().await.unwrap();
        assert_eq!(stopped, EngineStatus::Stopped);

        // Simulate abrupt server shutdown (pipe EOF) and confirm AppState disconnects cleanly.
        let _ = srv_stop_tx.send(true);
        let _ = srv_task.await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!state.is_service_connected());
        assert_eq!(state.status(), EngineStatus::Stopped);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_in_process_engine_succeeds_outside_tokio_runtime() {
        let dir = std::env::temp_dir().join(format!("approute_sync_init_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let cfg = Config::default();
        cfg.save_atomic(&config_path).unwrap();

        let (service_status_tx, _) = watch::channel((false, None));
        let state = Arc::new(AppState {
            config_path,
            recovery_notice: None,
            credentials: Arc::new(KeyringCredentials),
            shared_config: Arc::new(ArcSwap::from_pointee(cfg)),
            tracker: Arc::new(ProcessTracker::new()),
            proxy_health: Arc::new(DashMap::new()),
            events: EventSink::new(64),
            cached_status: Mutex::new(EngineStatus::Stopped),
            #[cfg(windows)]
            service_conn: Mutex::new(None),
            #[cfg(windows)]
            next_conn_id: AtomicU64::new(1),
            service_status_tx,
            in_process: Mutex::new(None),
            health_notify: Arc::new(Notify::new()),
            config_write_lock: AsyncMutex::new(()),
            exiting: AtomicBool::new(false),
            shutdown_done: AsyncMutex::new(false),
        });

        let holder = state
            .ensure_in_process_engine_with_monitor(false)
            .expect("ensure_in_process_engine_with_monitor should not panic outside tokio runtime");
        holder.forwarder_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
