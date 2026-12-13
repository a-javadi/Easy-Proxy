//! Shared application state bridging Tauri commands, `Config` persistence,
//! Windows Credential Manager, and the `pb_relay::Engine`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use pb_core::{Config, EngineStatus, Interceptor, ProcessTracker};
use pb_procinfo::{find_local_tcp_listener_pids, ProcessMonitor};
use pb_relay::{Engine, RelayConfig};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::credentials::KeyringCredentials;

pub struct AppState {
    pub config_path: PathBuf,
    pub recovery_notice: Option<String>,
    pub credentials: Arc<KeyringCredentials>,
    pub engine: Arc<Engine>,
    _monitor: Option<Arc<ProcessMonitor>>,
    loop_guard_task: AsyncMutex<Option<JoinHandle<()>>>,
    config_write_lock: Mutex<()>,
}

impl AppState {
    pub fn initialize() -> Result<Self> {
        let config_path = resolve_config_path();
        let (config, recovery_notice) = load_or_recover_config(&config_path);

        let shared_config = Arc::new(ArcSwap::from_pointee(config));
        let tracker = Arc::new(ProcessTracker::new());
        let credentials = Arc::new(KeyringCredentials);

        let monitor = match ProcessMonitor::start(Arc::clone(&tracker)) {
            Ok(mon) => Some(Arc::new(mon)),
            Err(err) => {
                warn!("ProcessMonitor failed to start: {err}");
                None
            }
        };

        let interceptor: Arc<dyn Interceptor> = build_platform_interceptor(
            Arc::clone(&shared_config),
            Arc::clone(&tracker),
            monitor.clone(),
        );

        let engine = Arc::new(Engine::with_shared_state(
            shared_config,
            Arc::clone(&tracker),
            interceptor,
            Arc::clone(&credentials) as Arc<dyn pb_relay::CredentialStore>,
            RelayConfig::default(),
        )?);

        Ok(Self {
            config_path,
            recovery_notice,
            credentials,
            engine,
            _monitor: monitor,
            loop_guard_task: AsyncMutex::new(None),
            config_write_lock: Mutex::new(()),
        })
    }

    /// Atomically validates, saves to disk, applies live to the engine, and refreshes loop-guard PIDs.
    pub fn update_config<F>(&self, mutate: F) -> Result<Config>
    where
        F: FnOnce(&mut Config) -> Result<()>,
    {
        let _guard = self
            .config_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut cfg = (*self.engine.current_config()).clone();
        mutate(&mut cfg)?;
        cfg.validate()?;
        cfg.save_atomic(&self.config_path)?;
        self.engine.apply_config(cfg.clone())?;
        self.refresh_loop_guard_now(&cfg);
        Ok(cfg)
    }

    pub fn replace_config(&self, cfg: Config) -> Result<Config> {
        let _guard = self
            .config_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cfg.validate()?;
        cfg.save_atomic(&self.config_path)?;
        self.engine.apply_config(cfg.clone())?;
        self.refresh_loop_guard_now(&cfg);
        Ok(cfg)
    }

    pub fn refresh_loop_guard_now(&self, cfg: &Config) {
        let local_ports: Vec<u16> = cfg
            .proxies
            .iter()
            .filter(|p| p.is_local_loopback())
            .map(|p| p.port)
            .collect();
        let pids = find_local_tcp_listener_pids(&local_ports);
        self.engine.rule_engine().set_local_proxy_pids(pids);
    }

    pub async fn start_engine(&self) -> Result<EngineStatus> {
        let current_cfg = self.engine.current_config();
        self.refresh_loop_guard_now(&current_cfg);
        self.engine.start().await?;

        // Start periodic loop-guard refresh while running.
        let mut lg_guard = self.loop_guard_task.lock().await;
        if let Some(old) = lg_guard.take() {
            old.abort();
        }
        let engine_ref = Arc::clone(&self.engine);
        *lg_guard = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                ticker.tick().await;
                let cfg = engine_ref.current_config();
                let ports: Vec<u16> = cfg
                    .proxies
                    .iter()
                    .filter(|p| p.is_local_loopback())
                    .map(|p| p.port)
                    .collect();
                let pids = find_local_tcp_listener_pids(&ports);
                engine_ref.rule_engine().set_local_proxy_pids(pids);
            }
        }));

        Ok(self.engine.status())
    }

    pub async fn stop_engine(&self) -> Result<EngineStatus> {
        {
            let mut lg_guard = self.loop_guard_task.lock().await;
            if let Some(handle) = lg_guard.take() {
                handle.abort();
            }
        }

        self.engine.stop().await?;
        Ok(self.engine.status())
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
