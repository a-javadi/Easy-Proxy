//! Headless Easy-Proxy CLI (M1 + M2).
//!
//! Run Easy-Proxy day-to-day from a JSON config file with `pb-cli run --config config.json`,
//! or launch mock proxies, validate configs, test proxies, and run local benchmarks.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use clap::{Parser, Subcommand};
use pb_core::{
    AppEntry, Config, ConnState, DomainMode, EngineStatus, Event, Interceptor, ProcessTracker,
    Proxy, ProxyKind, Target,
};
use pb_intercept::{MockConnOutcome, MockInterceptor};
use pb_procinfo::{find_local_tcp_listener_pids, list_grouped_processes, ProcessMonitor};
use pb_proxy::mock_server::{start_mock_http_connect, start_mock_socks5};
use pb_proxy::{parse_proxy_url, redact_url, test_proxy, ProxyCredentials, ProxyEndpoint};
use pb_relay::{Engine, InMemoryCredentials, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "pb-cli", about = "Easy-Proxy headless CLI & testing tools")]
struct Cli {
    #[arg(long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the full Easy-Proxy engine headlessly from a JSON config file (hot-reloads on edit).
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value_t = 2)]
        threads: usize,
        /// Optional proxy password override `credential_key=password` (repeatable, never logged).
        #[arg(long = "cred")]
        creds: Vec<String>,
        /// Debug flag for Scenario S8: deliberately stall worker 0 after N seconds to verify watchdog.
        #[arg(long)]
        simulate_stall_after_secs: Option<u64>,
        /// Optional auto-stop duration in seconds (for automated test harnesses).
        #[arg(long)]
        duration_secs: Option<u64>,
    },
    /// List currently running processes grouped by executable path.
    ListProcesses {
        #[arg(long)]
        include_system: bool,
    },
    /// Start an in-process mock SOCKS5 server logging every CONNECT request.
    MockSocks5 {
        #[arg(long, default_value = "127.0.0.1:19999")]
        bind: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Start an in-process mock HTTP CONNECT proxy server logging every CONNECT request.
    MockHttp {
        #[arg(long, default_value = "127.0.0.1:19998")]
        bind: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Parse a proxy URL and test connectivity against a test URL.
    TestProxy {
        /// Proxy URL, e.g. socks5://127.0.0.1:10808 or http://user:pass@host:8080
        url: String,
        #[arg(long, default_value = "http://cp.cloudflare.com/generate_204")]
        test_url: String,
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
    },
    /// Validate an Easy-Proxy JSON config file.
    ValidateConfig { path: PathBuf },
    /// Benchmark the relay + SOCKS5 pipeline locally via MockInterceptor (Section 15.4).
    Bench {
        #[arg(long, default_value_t = 64)]
        megabytes: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cli.log_level)),
        )
        .with_target(false)
        .init();

    match cli.cmd {
        Command::Run {
            config,
            threads,
            creds,
            simulate_stall_after_secs,
            duration_secs,
        } => {
            run_engine(
                config,
                threads,
                creds,
                simulate_stall_after_secs,
                duration_secs,
            )
            .await?;
        }
        Command::ListProcesses { include_system } => {
            let procs = list_grouped_processes(include_system);
            for p in &procs {
                println!(
                    "{:<28} pids={:?} path={}",
                    p.display_name, p.pids, p.exe_path
                );
            }
            println!("Total grouped executables: {}", procs.len());
        }
        Command::MockSocks5 {
            bind,
            username,
            password,
        } => {
            let creds = username.map(|u| ProxyCredentials {
                username: u,
                password: password.unwrap_or_default(),
            });
            let handle = start_mock_socks5(&bind, creds, None).await?;
            info!(addr = %handle.addr, "Mock SOCKS5 proxy listening (Ctrl+C to stop)");
            tokio::signal::ctrl_c().await?;
            info!(
                total_connects = handle.recorded().len(),
                "Mock SOCKS5 stopped"
            );
        }
        Command::MockHttp {
            bind,
            username,
            password,
        } => {
            let creds = username.map(|u| ProxyCredentials {
                username: u,
                password: password.unwrap_or_default(),
            });
            let handle = start_mock_http_connect(&bind, creds, None, Vec::new()).await?;
            info!(addr = %handle.addr, "Mock HTTP CONNECT proxy listening (Ctrl+C to stop)");
            tokio::signal::ctrl_c().await?;
            info!(
                total_connects = handle.recorded().len(),
                "Mock HTTP proxy stopped"
            );
        }
        Command::TestProxy {
            url,
            test_url,
            timeout_secs,
        } => {
            let safe_url = redact_url(&url);
            let parsed = parse_proxy_url(&url)?;
            let ep = ProxyEndpoint {
                kind: parsed.kind,
                host: parsed.host,
                port: parsed.port,
                credentials: parsed.credentials,
            };
            let health = test_proxy(&ep, &test_url, Duration::from_secs(timeout_secs)).await;
            println!(
                "proxy={safe_url} ok={} state={:?} latency_ms={:?} error={:?}",
                health.ok, health.state, health.latency_ms, health.error
            );
            if !health.ok {
                std::process::exit(1);
            }
        }
        Command::ValidateConfig { path } => {
            let cfg = Config::load(&path)?;
            println!(
                "VALID: version={} proxies={} apps={} domain_mode={:?}",
                cfg.version,
                cfg.proxies.len(),
                cfg.apps.len(),
                cfg.settings.domain_mode
            );
        }
        Command::Bench { megabytes } => {
            run_bench(megabytes).await?;
        }
    }

    Ok(())
}

async fn run_engine(
    config_path: PathBuf,
    threads: usize,
    cred_args: Vec<String>,
    simulate_stall_after_secs: Option<u64>,
    duration_secs: Option<u64>,
) -> Result<()> {
    let cfg = Config::load(&config_path)
        .with_context(|| format!("failed to load config from {}", config_path.display()))?;

    let creds = Arc::new(InMemoryCredentials::default());
    for pair in cred_args {
        if let Some((k, v)) = pair.split_once('=') {
            creds.set_password(k.trim(), v);
        }
    }

    let shared_cfg = Arc::new(ArcSwap::from_pointee(cfg.clone()));
    let tracker = Arc::new(ProcessTracker::new());

    // Start live ETW + Toolhelp process monitor feeding `tracker`.
    let monitor = Arc::new(ProcessMonitor::start(Arc::clone(&tracker))?);

    #[cfg(windows)]
    let interceptor: Arc<dyn Interceptor> = Arc::new(pb_intercept::WinDivertInterceptor::new(
        pb_intercept::WinDivertConfig {
            worker_threads: threads.max(1),
            simulate_stall_after_secs,
        },
        Arc::clone(&shared_cfg),
        Arc::clone(&tracker),
        Some(Arc::clone(&monitor)),
    ));

    #[cfg(not(windows))]
    let interceptor: Arc<dyn Interceptor> = {
        let _ = (threads, simulate_stall_after_secs);
        warn!("Running on non-Windows OS with MockInterceptor (no real OS traffic interception)");
        Arc::new(MockInterceptor::new())
    };

    let engine = Arc::new(Engine::with_shared_state(
        Arc::clone(&shared_cfg),
        Arc::clone(&tracker),
        interceptor,
        creds,
        RelayConfig::default(),
    )?);

    // Initial loop-guard discovery of local proxy listener PIDs (Scenario S6)
    refresh_loop_guard(&engine);

    // Subscribe to events before starting so we capture all startup/connection/warning/watchdog events
    let mut ev_rx = engine.subscribe();
    let (watchdog_tx, mut watchdog_rx) = tokio::sync::oneshot::channel::<()>();
    let event_task = tokio::spawn(async move {
        let mut wd_tx = Some(watchdog_tx);
        loop {
            match ev_rx.recv().await {
                Ok(Event::EngineState(st)) => {
                    info!(status = ?st, "ENGINE STATE");
                    if let EngineStatus::Error(msg) = st {
                        if msg.contains("watchdog") {
                            if let Some(tx) = wd_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                }
                Ok(Event::Warning(msg)) => {
                    warn!("{msg}");
                }
                Ok(Event::Connection(c)) => match c.state {
                    ConnState::Opened => {
                        info!(
                            id = c.id,
                            pid = c.pid,
                            exe = %c.exe,
                            dst = %c.dst,
                            domain = ?c.domain,
                            target = ?c.target,
                            "CONN OPENED"
                        );
                    }
                    ConnState::Blocked => {
                        info!(
                            pid = c.pid,
                            exe = %c.exe,
                            dst = %c.dst,
                            "CONN BLOCKED (RST)"
                        );
                    }
                    ConnState::Failed => {
                        warn!(
                            id = c.id,
                            pid = c.pid,
                            exe = %c.exe,
                            dst = %c.dst,
                            domain = ?c.domain,
                            error = ?c.error,
                            "CONN FAILED"
                        );
                    }
                    ConnState::Closed => {
                        info!(
                            id = c.id,
                            pid = c.pid,
                            exe = %c.exe,
                            dst = %c.dst,
                            domain = ?c.domain,
                            up = c.bytes_up,
                            down = c.bytes_down,
                            "CONN CLOSED"
                        );
                    }
                    ConnState::Updated => {}
                },
                Ok(Event::ProxyHealth { id, health }) => {
                    info!(proxy_id = %id, ok = health.ok, latency_ms = ?health.latency_ms, "PROXY HEALTH");
                }
                Ok(Event::Stats(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    warn!(dropped = n, "event logger lagged");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    engine.start().await?;
    let (p4, p6) = engine.relay_ports().await?;
    info!(
        config = %config_path.display(),
        relay_port_v4 = p4,
        relay_port_v6 = ?p6,
        proxies = cfg.proxies.len(),
        apps = cfg.apps.len(),
        "AppRoute engine running (edit config file for live hot-reload; Ctrl+C to stop)"
    );

    // Background config hot-reload watcher + periodic loop-guard refresher
    let (bg_stop_tx, mut bg_stop_rx) = tokio::sync::watch::channel(false);
    let engine_bg = Arc::clone(&engine);
    let path_bg = config_path.clone();
    let bg_task = tokio::spawn(async move {
        let mut last_mtime = file_mtime(&path_bg);
        let mut tick_count: u32 = 0;
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                _ = bg_stop_rx.changed() => {
                    if *bg_stop_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    tick_count = tick_count.wrapping_add(1);
                    // Hot-reload on config file modification (Scenario S3)
                    let cur_mtime = file_mtime(&path_bg);
                    if cur_mtime.is_some() && cur_mtime != last_mtime {
                        last_mtime = cur_mtime;
                        match Config::load(&path_bg) {
                            Ok(new_cfg) => {
                                if let Err(err) = engine_bg.apply_config(new_cfg) {
                                    warn!(error = %err, "hot-reload apply_config failed");
                                } else {
                                    info!(path = %path_bg.display(), "CONFIG HOT-RELOADED");
                                    refresh_loop_guard(&engine_bg);
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "hot-reload failed to parse config; keeping previous rules");
                            }
                        }
                    }
                    // Refresh local proxy listener PIDs every 2s (Scenario S6)
                    if tick_count.is_multiple_of(4) {
                        refresh_loop_guard(&engine_bg);
                    }
                }
            }
        }
    });

    let mut watchdog_tripped = false;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Ctrl+C received, stopping AppRoute engine...");
        }
        _ = &mut watchdog_rx => {
            watchdog_tripped = true;
            error!("Watchdog tripped; exiting after releasing WinDivert handles");
        }
        _ = async {
            match duration_secs {
                Some(s) => tokio::time::sleep(Duration::from_secs(s)).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            info!("Duration elapsed, stopping AppRoute engine...");
        }
    }

    let _ = bg_stop_tx.send(true);
    let _ = bg_task.await;
    let _ = engine.stop().await;
    drop(engine);
    drop(monitor);
    event_task.abort();

    if watchdog_tripped {
        std::process::exit(0);
    }
    Ok(())
}

fn refresh_loop_guard(engine: &Engine) {
    let cfg = engine.current_config();
    let local_ports: Vec<u16> = cfg
        .proxies
        .iter()
        .filter(|p| p.is_local_loopback())
        .map(|p| p.port)
        .collect();
    let pids = find_local_tcp_listener_pids(&local_ports);
    engine.rule_engine().set_local_proxy_pids(pids);
}

fn file_mtime(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

async fn run_bench(megabytes: usize) -> Result<()> {
    let total_bytes: u64 = (megabytes.max(1) as u64) * 1024 * 1024;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let sink_addr = listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut remaining = total_bytes;
            while remaining > 0 {
                let n = (remaining as usize).min(chunk.len());
                if s.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                remaining -= n as u64;
            }
            let _ = s.shutdown().await;
        }
    });

    let mock_socks = start_mock_socks5("127.0.0.1:0", None, Some(sink_addr)).await?;
    let proxy_id = Uuid::new_v4();
    let mut cfg = Config::default();
    cfg.settings.domain_mode = DomainMode::IpOnly;
    cfg.proxies.push(Proxy {
        id: proxy_id,
        name: "bench-socks5".into(),
        kind: ProxyKind::Socks5,
        host: mock_socks.addr.ip().to_string(),
        port: mock_socks.addr.port(),
        username: None,
        credential_key: None,
    });
    cfg.apps.push(AppEntry {
        id: Uuid::new_v4(),
        exe_path: r"C:\bench\client.exe".into(),
        display_name: "BenchClient".into(),
        include_children: false,
        target: Target::Proxy(proxy_id),
        canvas: None,
        child_rules: Vec::new(),
    });

    let mock = Arc::new(MockInterceptor::new());
    let creds = Arc::new(InMemoryCredentials::default());
    let engine = Engine::new(cfg, Arc::clone(&mock) as Arc<dyn Interceptor>, creds)?;
    engine
        .process_tracker()
        .on_process_start(4242, 1, None, r"C:\bench\client.exe");

    engine.start().await?;

    let start = Instant::now();
    let outcome = mock
        .connect(4242, "client.exe", "93.184.216.34:443".parse()?)
        .await?;
    let MockConnOutcome::Proxied(mut stream) = outcome else {
        anyhow::bail!("benchmark flow was not proxied");
    };

    let mut received: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        received += n as u64;
    }
    let elapsed = start.elapsed();
    let mbps = (received as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;

    println!(
        "BENCH OK: transferred={} MiB ({} bytes) in {:.3}s => {:.1} Mbit/s",
        received / (1024 * 1024),
        received,
        elapsed.as_secs_f64(),
        mbps
    );

    engine.stop().await?;
    Ok(())
}
