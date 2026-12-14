//! Shared application state bridging Tauri commands, `Config` persistence,
//! Windows Credential Manager, and the `pb_relay::Engine`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use pb_core::{Config, EngineStatus, Interceptor, ProcessTracker, ProxyHealth};
use pb_procinfo::{find_local_tcp_listener_pids, ProcessMonitor};
use pb_relay::{Engine, RelayConfig};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, warn};
use uuid::Uuid;

use crate::credentials::KeyringCredentials;

pub struct AppState {
    pub config_path: PathBuf,
    pub recovery_notice: Option<String>,
    pub credentials: Arc<KeyringCredentials>,
    pub engine: Arc<Engine>,
    pub proxy_health: Arc<DashMap<Uuid, ProxyHealth>>,
    _monitor: Option<Arc<ProcessMonitor>>,
    loop_guard_task: AsyncMutex<Option<JoinHandle<()>>>,
    health_notify: Arc<Notify>,
    config_write_lock: Mutex<()>,
    exiting: AtomicBool,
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
            proxy_health: Arc::new(DashMap::new()),
            _monitor: monitor,
            loop_guard_task: AsyncMutex::new(None),
            health_notify: Arc::new(Notify::new()),
            config_write_lock: Mutex::new(()),
            exiting: AtomicBool::new(false),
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
        self.prune_proxy_health(&cfg);
        self.health_notify.notify_one();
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
        self.prune_proxy_health(&cfg);
        self.health_notify.notify_one();
        Ok(cfg)
    }

    pub fn begin_exit(&self) -> bool {
        !self.exiting.swap(true, Ordering::SeqCst)
    }

    fn prune_proxy_health(&self, cfg: &Config) {
        let valid: HashSet<Uuid> = cfg.proxies.iter().map(|p| p.id).collect();
        self.proxy_health.retain(|id, _| valid.contains(id));
    }

    /// Tests one proxy via the engine, caches the latest health result, and returns it.
    pub async fn test_proxy(&self, id: Uuid) -> ProxyHealth {
        let health = self.engine.test_proxy(id).await;
        if self
            .engine
            .current_config()
            .proxies
            .iter()
            .any(|p| p.id == id)
        {
            self.proxy_health.insert(id, health.clone());
        }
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
    /// and emitting `easy-proxy://proxy-health` via the engine event bus for each proxy.
    pub async fn test_all_proxies(self: &Arc<Self>) -> HashMap<Uuid, ProxyHealth> {
        let cfg = self.engine.current_config();
        self.prune_proxy_health(&cfg);
        let ids: Vec<Uuid> = cfg.proxies.iter().map(|p| p.id).collect();
        if ids.is_empty() {
            return HashMap::new();
        }

        let sem = Arc::new(Semaphore::new(4));
        let mut join_set = JoinSet::new();
        for id in ids {
            let state = Arc::clone(self);
            let sem_ref = Arc::clone(&sem);
            join_set.spawn(async move {
                let Ok(_permit) = sem_ref.acquire_owned().await else {
                    return None;
                };
                let health = state.test_proxy(id).await;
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

    /// Periodic background health check loop: waits ~5s after launch, then tests all
    /// configured proxies every `health_check_interval_secs` when `> 0`.
    pub async fn run_health_check_loop(self: Arc<Self>) {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut last_run: Option<tokio::time::Instant> = None;

        loop {
            let cfg = self.engine.current_config();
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

    pub fn refresh_loop_guard_now(&self, cfg: &Config) {
        let local_ports: Vec<u16> = cfg
            .proxies
            .iter()
            .filter(|p| p.is_local_loopback())
            .map(|p| p.port)
            .collect();
        let pids = if local_ports.is_empty() {
            HashSet::new()
        } else {
            find_local_tcp_listener_pids(&local_ports)
        };
        self.engine.rule_engine().set_local_proxy_pids(pids);
    }

    pub async fn start_engine(&self) -> Result<EngineStatus> {
        let current_cfg = self.engine.current_config();
        self.refresh_loop_guard_now(&current_cfg);
        self.engine.start().await?;

        // Start periodic loop-guard refresh (500ms) while running so newly spawned local proxies are excluded promptly.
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
                let ports: Vec<u16> = cfg
                    .proxies
                    .iter()
                    .filter(|p| p.is_local_loopback())
                    .map(|p| p.port)
                    .collect();
                let pids = if ports.is_empty() {
                    HashSet::new()
                } else {
                    find_local_tcp_listener_pids(&ports)
                };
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
                shared_config,
                tracker,
                interceptor,
                Arc::clone(&credentials) as Arc<dyn pb_relay::CredentialStore>,
                RelayConfig::default(),
            )
            .unwrap(),
        );
        Arc::new(AppState {
            config_path,
            recovery_notice: None,
            credentials,
            engine,
            proxy_health: Arc::new(DashMap::new()),
            _monitor: None,
            loop_guard_task: AsyncMutex::new(None),
            health_notify: Arc::new(Notify::new()),
            config_write_lock: Mutex::new(()),
            exiting: AtomicBool::new(false),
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
            });
        }

        let state = test_state(&dir, cfg);
        let mut rx = state.engine.subscribe();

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
        let mut trimmed = (*state.engine.current_config()).clone();
        trimmed.proxies.truncate(1);
        state.replace_config(trimmed).unwrap();
        let after_prune = state.proxy_health_map();
        assert_eq!(after_prune.len(), 1);
        assert!(after_prune.contains_key(&ids[0]));

        accept_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
