//! Narrow Engine API (Section 11) — the single surface used by the CLI, GUI, and future service.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use arc_swap::ArcSwap;
use chrono::Utc;
use dashmap::DashMap;
use pb_core::{
    Config, EngineStatus, Event, EventSink, FlowTable, InterceptCtx, InterceptHandle, Interceptor,
    ProcessTracker, ProxyHealth, ProxyHealthState, RuleEngine, StatsSnapshot,
};
use pb_proxy::{test_proxy_chain, ProxyCredentials, ProxyEndpoint};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::relay::{RelayConfig, RelayServer, RelayStats};

/// Abstraction over OS credential storage (Windows Credential Manager in M3, in-memory in tests/CLI).
pub trait CredentialStore: Send + Sync {
    fn get_password(&self, key: &str) -> Option<String>;
}

/// Simple in-memory credential store for tests and headless CLI.
#[derive(Default)]
pub struct InMemoryCredentials {
    map: DashMap<String, String>,
}

impl InMemoryCredentials {
    pub fn set_password(&self, key: impl Into<String>, password: impl Into<String>) {
        self.map.insert(key.into(), password.into());
    }
}

impl CredentialStore for InMemoryCredentials {
    fn get_password(&self, key: &str) -> Option<String> {
        self.map.get(key).map(|v| v.value().clone())
    }
}

struct RunningState {
    intercept_handle: Option<Box<dyn InterceptHandle>>,
    shutdown_tx: watch::Sender<bool>,
    relay_task: JoinHandle<()>,
    bg_task: JoinHandle<()>,
    relay_port_v4: u16,
    relay_port_v6: Option<u16>,
}

pub struct Engine {
    config: Arc<ArcSwap<Config>>,
    interceptor: Arc<dyn Interceptor>,
    credentials: Arc<dyn CredentialStore>,
    tracker: Arc<ProcessTracker>,
    rules: Arc<RuleEngine>,
    flows: Arc<FlowTable>,
    events: EventSink,
    relay_cfg: RelayConfig,
    relay_stats: Arc<RelayStats>,
    status: Mutex<EngineStatus>,
    running: tokio::sync::Mutex<Option<RunningState>>,
}

impl Engine {
    pub fn new(
        config: Config,
        interceptor: Arc<dyn Interceptor>,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self> {
        Self::with_relay_config(config, interceptor, credentials, RelayConfig::default())
    }

    pub fn with_relay_config(
        config: Config,
        interceptor: Arc<dyn Interceptor>,
        credentials: Arc<dyn CredentialStore>,
        relay_cfg: RelayConfig,
    ) -> Result<Self> {
        let tracker = Arc::new(ProcessTracker::new());
        let shared_config = Arc::new(ArcSwap::from_pointee(config));
        Self::with_shared_state(shared_config, tracker, interceptor, credentials, relay_cfg)
    }

    /// Creates an `Engine` sharing `config` and `tracker` with a platform interceptor / process monitor.
    pub fn with_shared_state(
        config: Arc<ArcSwap<Config>>,
        tracker: Arc<ProcessTracker>,
        interceptor: Arc<dyn Interceptor>,
        credentials: Arc<dyn CredentialStore>,
        relay_cfg: RelayConfig,
    ) -> Result<Self> {
        let current = config.load();
        current.validate()?;
        let events = EventSink::new(2048);
        let rules = Arc::new(RuleEngine::new(
            std::process::id(),
            &current,
            Arc::clone(&tracker),
            events.clone(),
        )?);
        let flows = Arc::new(FlowTable::new(16_384));

        Ok(Self {
            config,
            interceptor,
            credentials,
            tracker,
            rules,
            flows,
            events,
            relay_cfg,
            relay_stats: Arc::new(RelayStats::default()),
            status: Mutex::new(EngineStatus::Stopped),
            running: tokio::sync::Mutex::new(None),
        })
    }

    pub async fn start(&self) -> Result<()> {
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        self.set_status(EngineStatus::Starting);

        let relay = match RelayServer::bind(
            Arc::clone(&self.flows),
            Arc::clone(&self.config),
            Arc::clone(&self.credentials),
            self.events.clone(),
            self.relay_cfg.clone(),
            Arc::clone(&self.relay_stats),
        )
        .await
        {
            Ok(r) => r,
            Err(err) => {
                self.set_status(EngineStatus::Error(err.to_string()));
                return Err(err);
            }
        };

        let relay_port_v4 = relay.port_v4();
        let relay_port_v6 = relay.port_v6();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let relay_task = tokio::spawn(relay.run(shutdown_rx.clone()));

        let ctx = InterceptCtx {
            relay_port_v4,
            relay_port_v6,
            decider: Arc::clone(&self.rules) as Arc<dyn pb_core::Decider>,
            flows: Arc::clone(&self.flows),
            events: self.events.clone(),
        };

        let intercept_handle = match self.interceptor.start(ctx) {
            Ok(h) => h,
            Err(err) => {
                let _ = shutdown_tx.send(true);
                let _ = relay_task.await;
                self.set_status(EngineStatus::Error(err.to_string()));
                return Err(err);
            }
        };

        // Background task: sweep expired flows + emit 1s stats snapshots
        let flows_bg = Arc::clone(&self.flows);
        let stats_bg = Arc::clone(&self.relay_stats);
        let events_bg = self.events.clone();
        let mut rx_bg = shutdown_rx;
        let bg_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = rx_bg.changed() => {
                        if *rx_bg.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        flows_bg.sweep_expired(
                            Duration::from_secs(30),
                            Duration::from_secs(300),
                            Duration::from_secs(5),
                        );
                        events_bg.emit(Event::Stats(StatsSnapshot {
                            active_flows: flows_bg.len(),
                            total_connections: stats_bg.total_connections.load(Ordering::Relaxed),
                            total_blocked: 0,
                            total_bytes_up: stats_bg.total_bytes_up.load(Ordering::Relaxed),
                            total_bytes_down: stats_bg.total_bytes_down.load(Ordering::Relaxed),
                        }));
                    }
                }
            }
        });

        *guard = Some(RunningState {
            intercept_handle: Some(intercept_handle),
            shutdown_tx,
            relay_task,
            bg_task,
            relay_port_v4,
            relay_port_v6,
        });
        self.set_status(EngineStatus::Running);
        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        let mut guard = self.running.lock().await;
        let Some(mut state) = guard.take() else {
            self.set_status(EngineStatus::Stopped);
            return Ok(());
        };

        // Graceful stop order (Section 14):
        // 1. Stop interceptor first (no new redirects).
        if let Some(handle) = state.intercept_handle.take() {
            handle.stop();
        }
        // 2. Stop relay accept loop & background tasks.
        let _ = state.shutdown_tx.send(true);
        let _ = state.relay_task.await;
        let _ = state.bg_task.await;
        // 3. Clear flow table.
        self.flows.clear();
        self.set_status(EngineStatus::Stopped);
        Ok(())
    }

    pub fn status(&self) -> EngineStatus {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Hot-reloads configuration atomically (applies immediately to new flows).
    pub fn apply_config(&self, cfg: Config) -> Result<()> {
        cfg.validate()?;
        self.rules.apply_config(&cfg)?;
        self.config.store(Arc::new(cfg));
        Ok(())
    }

    pub fn current_config(&self) -> Arc<Config> {
        self.config.load_full()
    }

    pub async fn test_proxy(&self, id: Uuid) -> ProxyHealth {
        let cfg = self.config.load();
        let hops = match cfg.resolve_proxy_chain(id) {
            Ok(h) => h,
            Err(err) => {
                let health = ProxyHealth {
                    state: ProxyHealthState::Down,
                    ok: false,
                    latency_ms: None,
                    error: Some(err.to_string()),
                    checked_at: Utc::now(),
                };
                self.events.emit(Event::ProxyHealth {
                    id,
                    health: health.clone(),
                });
                return health;
            }
        };

        let mut chain = Vec::with_capacity(hops.len());
        for (idx, p) in hops.into_iter().enumerate() {
            let creds = p.username.as_ref().map(|u| ProxyCredentials {
                username: u.clone(),
                password: p
                    .credential_key
                    .as_deref()
                    .and_then(|k| self.credentials.get_password(k))
                    .unwrap_or_default(),
            });
            let outbound_bind = if idx == 0 {
                match p.adapter_id.as_deref() {
                    Some(adapter_id) if !p.is_local_loopback() => {
                        match pb_procinfo::resolve_network_adapter(adapter_id)
                            .ok_or_else(|| format!("network adapter `{adapter_id}` not found"))
                            .and_then(|info| pb_proxy::OutboundBind::from_adapter(&info))
                        {
                            Ok(bind) => Some(bind),
                            Err(err) => {
                                let health = ProxyHealth {
                                    state: ProxyHealthState::Down,
                                    ok: false,
                                    latency_ms: None,
                                    error: Some(err),
                                    checked_at: Utc::now(),
                                };
                                self.events.emit(Event::ProxyHealth {
                                    id,
                                    health: health.clone(),
                                });
                                return health;
                            }
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            chain.push(ProxyEndpoint {
                kind: p.kind,
                host: p.host.clone(),
                port: p.port,
                credentials: creds,
                outbound_bind,
            });
        }
        let health =
            test_proxy_chain(&chain, &cfg.settings.test_url, Duration::from_secs(10)).await;
        self.events.emit(Event::ProxyHealth {
            id,
            health: health.clone(),
        });
        health
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn rule_engine(&self) -> &Arc<RuleEngine> {
        &self.rules
    }

    pub fn process_tracker(&self) -> &Arc<ProcessTracker> {
        &self.tracker
    }

    pub fn flow_table(&self) -> &Arc<FlowTable> {
        &self.flows
    }

    pub fn relay_stats(&self) -> &Arc<RelayStats> {
        &self.relay_stats
    }

    pub async fn relay_ports(&self) -> Result<(u16, Option<u16>)> {
        let guard = self.running.lock().await;
        match guard.as_ref() {
            Some(s) => Ok((s.relay_port_v4, s.relay_port_v6)),
            None => bail!("engine is not running"),
        }
    }

    fn set_status(&self, new_status: EngineStatus) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = new_status.clone();
        self.events.emit(Event::EngineState(new_status));
    }
}

use std::sync::atomic::Ordering;
