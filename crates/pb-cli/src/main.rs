//! Headless Easy-Proxy CLI (M1 + M2).
//!
//! Run Easy-Proxy day-to-day from a JSON config file with `pb-cli run --config config.json`,
//! or launch mock proxies, validate configs, test proxies, and run local benchmarks.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use clap::{Parser, Subcommand};
use pb_core::{
    AppEntry, ChildRule, Config, ConnState, Decider, Decision, DomainMode, EngineStatus, Event,
    EventSink, Interceptor, NewConn, ProcessTracker, Proxy, ProxyKind, RuleEngine, Target,
};
use pb_intercept::packet::{
    build_rst_from_syn, packet_wire_len, parse_ip_tcp, parse_ip_udp, recalc_checksums,
    rewrite_client_to_relay, rewrite_relay_to_client, verify_checksums, IPPROTO_TCP, IPPROTO_UDP,
    TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use pb_intercept::{MockConnOutcome, MockInterceptor};
use pb_procinfo::{find_local_tcp_listener_pids_by_port, list_grouped_processes, ProcessMonitor};
use pb_proxy::http_connect::{
    parse_connect_response, parse_connect_status_line, HttpConnectParse, MAX_RESPONSE_HEADER_BYTES,
};
use pb_proxy::mock_server::{start_mock_http_connect, start_mock_socks5};
use pb_proxy::socks5::{parse_connect_reply, parse_method_reply, parse_userpass_reply};
use pb_proxy::{parse_proxy_url, redact_url, test_proxy, ProxyCredentials, ProxyEndpoint};
use pb_relay::sniff::{
    inspect_buffer, parse_http_host, parse_tls_sni, ParseStatus, MAX_SNIFF_BYTES,
};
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
    /// Benchmark RuleEngine decisions, pure-Rust packet rewrites, and relay + SOCKS5 throughput.
    Bench {
        #[arg(long, default_value_t = 64)]
        megabytes: usize,
        /// Iterations per micro-benchmark scenario (RuleEngine decisions / packet rewrites).
        #[arg(long, default_value_t = 2_000_000)]
        iterations: u64,
    },
    /// Time-bounded deterministic + mutation fuzzing of all untrusted-input parsers.
    /// Exits non-zero on any panic or invariant violation.
    Fuzz {
        #[arg(long, default_value_t = 5)]
        seconds: u64,
        #[arg(long, default_value_t = 0x00C0_FFEE)]
        seed: u64,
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
                outbound_bind: None,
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
        Command::Bench {
            megabytes,
            iterations,
        } => {
            run_bench(megabytes, iterations).await?;
        }
        Command::Fuzz { seconds, seed } => {
            run_fuzz(seconds, seed)?;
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
                Ok(Event::DnsHealth { id, health }) => {
                    info!(dns_id = %id, ok = health.ok, latency_ms = ?health.latency_ms, "DNS HEALTH");
                }
                Ok(Event::Stats(_))
                | Ok(Event::UpdateProgress(_))
                | Ok(Event::HotspotStatus(_)) => {}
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

fn file_mtime(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

async fn run_bench(megabytes: usize, iterations: u64) -> Result<()> {
    let iterations = iterations.max(1);
    println!("[1/3] RuleEngine hot-path decisions ({iterations} iterations/scenario)");
    bench_rule_engine(iterations)?;
    println!("[2/3] Pure-Rust packet parse + rewrite ({iterations} iterations/scenario)");
    bench_packet_rewrite(iterations)?;
    println!("[3/3] End-to-end Relay + SOCKS5 streaming throughput ({megabytes} MiB)");
    bench_relay_throughput(megabytes).await
}

async fn bench_relay_throughput(megabytes: usize) -> Result<()> {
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
        adapter_id: None,
        upstream_proxy_id: None,
        dns_server_id: None,
    });
    cfg.apps.push(AppEntry {
        id: Uuid::new_v4(),
        exe_path: r"C:\bench\client.exe".into(),
        display_name: "BenchClient".into(),
        include_children: false,
        target: Target::Proxy(proxy_id),
        canvas: None,
        child_rules: Vec::new(),
        dns_server_id: None,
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

fn bench_rule_engine(iterations: u64) -> Result<()> {
    let p1 = Uuid::new_v4();
    let p2 = Uuid::new_v4();
    let app_id = Uuid::new_v4();
    let child_rule_id = Uuid::new_v4();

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
        id: app_id,
        exe_path: r"C:\Apps\Ide.exe".into(),
        display_name: "IDE".into(),
        include_children: true,
        target: Target::Proxy(p1),
        canvas: None,
        child_rules: vec![ChildRule {
            id: child_rule_id,
            exe_path: "python.exe".into(),
            display_name: "Python".into(),
            target: Target::Proxy(p2),
        }],
        dns_server_id: None,
    });

    let tracker = Arc::new(ProcessTracker::new());
    let events = EventSink::new(16);
    let engine = RuleEngine::new(999, &cfg, Arc::clone(&tracker), events)?;
    tracker.on_process_start(100, 10, None, r"C:\Apps\Ide.exe");
    tracker.on_process_start(101, 20, Some(100), r"C:\Python312\python.exe");
    tracker.on_process_start(200, 30, None, r"C:\Windows\System32\svchost.exe");

    let src = "192.168.1.50:55000".parse()?;
    let dst = "93.184.216.34:443".parse()?;

    let scenarios = [
        (
            "matched_proxy",
            NewConn { pid: 100, src, dst },
            Decision::Proxy {
                proxy_id: p1,
                app_id: Some(app_id),
            },
        ),
        (
            "overridden_child",
            NewConn { pid: 101, src, dst },
            Decision::Proxy {
                proxy_id: p2,
                app_id: Some(app_id),
            },
        ),
        (
            "unmatched_direct",
            NewConn { pid: 200, src, dst },
            Decision::Direct,
        ),
    ];

    for (name, conn, expected) in scenarios {
        // Warmup & correctness check
        assert_eq!(engine.decide(&conn), expected);
        let start = Instant::now();
        for _ in 0..iterations {
            let d = engine.decide(black_box(&conn));
            black_box(d);
        }
        let elapsed = start.elapsed();
        let secs = elapsed.as_secs_f64().max(1e-9);
        let m_per_sec = (iterations as f64) / secs / 1_000_000.0;
        let ns_per = secs * 1_000_000_000.0 / (iterations as f64);
        println!("  {name:<18} {m_per_sec:>7.2} M decisions/s ({ns_per:>6.1} ns/decision)");
    }

    Ok(())
}

fn bench_packet_rewrite(iterations: u64) -> Result<()> {
    let mut pkt_v4 = vec![0u8; 64];
    pkt_v4[0] = 0x45;
    pkt_v4[2..4].copy_from_slice(&64u16.to_be_bytes());
    pkt_v4[8] = 64;
    pkt_v4[9] = IPPROTO_TCP;
    pkt_v4[12..16].copy_from_slice(&[192, 168, 1, 50]);
    pkt_v4[16..20].copy_from_slice(&[93, 184, 216, 34]);
    pkt_v4[20..22].copy_from_slice(&55000u16.to_be_bytes());
    pkt_v4[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt_v4[32] = 0x50;
    pkt_v4[33] = TCP_FLAG_ACK;

    let mut pkt_v6 = vec![0u8; 80];
    pkt_v6[0] = 0x60;
    pkt_v6[4..6].copy_from_slice(&40u16.to_be_bytes());
    pkt_v6[6] = IPPROTO_TCP;
    pkt_v6[7] = 64;
    pkt_v6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pkt_v6[24..40].copy_from_slice(&[
        0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0, 1, 0, 0, 0, 0, 0, 0, 0x02, 0x48,
    ]);
    pkt_v6[40..42].copy_from_slice(&55000u16.to_be_bytes());
    pkt_v6[42..44].copy_from_slice(&443u16.to_be_bytes());
    pkt_v6[52] = 0x50;
    pkt_v6[53] = TCP_FLAG_ACK;

    // Warmup
    let m4 = parse_ip_tcp(&pkt_v4).context("bench v4 packet invalid")?;
    let m6 = parse_ip_tcp(&pkt_v6).context("bench v6 packet invalid")?;
    black_box((m4, m6));

    let start = Instant::now();
    for i in 0..iterations {
        let meta = parse_ip_tcp(black_box(&pkt_v4)).unwrap();
        let res = rewrite_client_to_relay(black_box(&mut pkt_v4), &meta, 40000 ^ ((i & 1) as u16));
        let _ = black_box(res);
    }
    print_pkt_rate("ipv4_client_to_relay", iterations, start.elapsed());

    let start = Instant::now();
    for i in 0..iterations {
        let meta = parse_ip_tcp(black_box(&pkt_v4)).unwrap();
        let res = rewrite_relay_to_client(black_box(&mut pkt_v4), &meta, 443 ^ ((i & 1) as u16));
        let _ = black_box(res);
    }
    print_pkt_rate("ipv4_relay_to_client", iterations, start.elapsed());

    let start = Instant::now();
    for i in 0..iterations {
        let meta = parse_ip_tcp(black_box(&pkt_v6)).unwrap();
        let res = rewrite_client_to_relay(black_box(&mut pkt_v6), &meta, 40000 ^ ((i & 1) as u16));
        let _ = black_box(res);
    }
    print_pkt_rate("ipv6_client_to_relay", iterations, start.elapsed());

    let start = Instant::now();
    for i in 0..iterations {
        let meta = parse_ip_tcp(black_box(&pkt_v6)).unwrap();
        let res = rewrite_relay_to_client(black_box(&mut pkt_v6), &meta, 443 ^ ((i & 1) as u16));
        let _ = black_box(res);
    }
    print_pkt_rate("ipv6_relay_to_client", iterations, start.elapsed());

    Ok(())
}

fn print_pkt_rate(label: &str, iterations: u64, elapsed: Duration) {
    let secs = elapsed.as_secs_f64().max(1e-9);
    let m_per_sec = (iterations as f64) / secs / 1_000_000.0;
    let ns_per = secs * 1_000_000_000.0 / (iterations as f64);
    println!("  {label:<22} {m_per_sec:>7.2} M pkts/s ({ns_per:>6.1} ns/pkt)");
}

struct FuzzRng(u64);

impl FuzzRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next() as usize) % max
        }
    }
}

fn mutate_bytes(rng: &mut FuzzRng, seeds: &[Vec<u8>], max_len: usize, buf: &mut Vec<u8>) {
    buf.clear();
    let seed_idx = rng.range(seeds.len());
    buf.extend_from_slice(&seeds[seed_idx]);

    let strategy = rng.range(5);
    match strategy {
        0 => {
            // Bit flips (1..=4 bits)
            if !buf.is_empty() {
                let flips = 1 + rng.range(4);
                for _ in 0..flips {
                    let pos = rng.range(buf.len());
                    let bit = 1u8 << rng.range(8);
                    buf[pos] ^= bit;
                }
            }
        }
        1 => {
            // Byte overwrite with boundary/protocol-interesting bytes
            const INTERESTING: &[u8] = &[
                0x00, 0x01, 0x03, 0x04, 0x05, 0x0A, 0x0D, 0x16, 0x20, 0x25, 0x2F, 0x3A, 0x40, 0x45,
                0x60, 0x7F, 0xFF,
            ];
            if !buf.is_empty() {
                let writes = 1 + rng.range(4);
                for _ in 0..writes {
                    let pos = rng.range(buf.len());
                    buf[pos] = if rng.range(2) == 0 {
                        INTERESTING[rng.range(INTERESTING.len())]
                    } else {
                        rng.next() as u8
                    };
                }
            }
        }
        2 => {
            // Truncation (especially around header boundaries 0..=64)
            if !buf.is_empty() {
                let cut = if rng.range(2) == 0 {
                    rng.range(buf.len().min(65))
                } else {
                    rng.range(buf.len() + 1)
                };
                buf.truncate(cut);
            }
        }
        3 => {
            // Insert/splice random bytes
            let extra = 1 + rng.range(32);
            for _ in 0..extra {
                if buf.len() >= max_len {
                    break;
                }
                let pos = rng.range(buf.len() + 1);
                buf.insert(pos, rng.next() as u8);
            }
        }
        _ => {
            // Oversized / boundary-length expansion
            let target_len = match rng.range(4) {
                0 => 0,
                1 => rng.range(64),
                2 => MAX_SNIFF_BYTES + rng.range(128),
                _ => max_len,
            }
            .min(max_len);
            if target_len < buf.len() {
                buf.truncate(target_len);
            } else {
                let fill = (rng.next() as u8) | 0x20;
                buf.resize(target_len, fill);
            }
        }
    }
}

fn hex_preview(data: &[u8]) -> String {
    let mut out = String::new();
    for &b in data.iter().take(64) {
        let _ = write!(out, "{b:02x}");
    }
    if data.len() > 64 {
        let _ = write!(out, "...({} bytes total)", data.len());
    }
    out
}

fn build_tls_seed(sni: &str, padding: usize) -> Vec<u8> {
    let mut ext = Vec::new();
    if !sni.is_empty() {
        let n = sni.as_bytes();
        let list_len = 3 + n.len();
        let ext_len = 2 + list_len;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(n.len() as u16).to_be_bytes());
        ext.extend_from_slice(n);
    }
    if padding > 0 {
        ext.extend_from_slice(&0x0015u16.to_be_bytes());
        ext.extend_from_slice(&(padding as u16).to_be_bytes());
        ext.resize(ext.len() + padding, 0x00);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01);
    let hsl = body.len();
    hs.push(((hsl >> 16) & 0xFF) as u8);
    hs.push(((hsl >> 8) & 0xFF) as u8);
    hs.push((hsl & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_v4_syn_seed(ihl_words: u8) -> Vec<u8> {
    let ihl = usize::from(ihl_words) * 4;
    let total = ihl + 20;
    let mut p = vec![0u8; total];
    p[0] = 0x40 | ihl_words;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = IPPROTO_TCP;
    p[12..16].copy_from_slice(&[192, 168, 1, 10]);
    p[16..20].copy_from_slice(&[1, 1, 1, 1]);
    p[ihl..ihl + 2].copy_from_slice(&51000u16.to_be_bytes());
    p[ihl + 2..ihl + 4].copy_from_slice(&443u16.to_be_bytes());
    p[ihl + 4..ihl + 8].copy_from_slice(&12345u32.to_be_bytes());
    p[ihl + 12] = 0x50;
    p[ihl + 13] = TCP_FLAG_SYN;
    let _ = recalc_checksums(&mut p);
    p
}

fn build_v6_syn_seed() -> Vec<u8> {
    let mut p = vec![0u8; 60];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&20u16.to_be_bytes());
    p[6] = IPPROTO_TCP;
    p[7] = 64;
    p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    p[24..40].copy_from_slice(&[
        0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
    ]);
    p[40..42].copy_from_slice(&52000u16.to_be_bytes());
    p[42..44].copy_from_slice(&443u16.to_be_bytes());
    p[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
    p[52] = 0x50;
    p[53] = TCP_FLAG_SYN;
    let _ = recalc_checksums(&mut p);
    p
}

fn build_v4_udp_seed() -> Vec<u8> {
    let mut p = vec![0u8; 32];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&32u16.to_be_bytes());
    p[9] = IPPROTO_UDP;
    p[12..16].copy_from_slice(&[10, 0, 0, 2]);
    p[16..20].copy_from_slice(&[8, 8, 8, 8]);
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p
}

fn run_fuzz(seconds: u64, seed: u64) -> Result<()> {
    let mut rng = FuzzRng(seed);
    let total_budget = Duration::from_secs(seconds.max(1));
    let per_parser = total_budget / 5;
    let mut buf = Vec::with_capacity(MAX_RESPONSE_HEADER_BYTES + 256);

    println!(
        "FUZZ START: seconds={} seed={seed:#018x} (budget {:.2}s/parser across 5 parsers)",
        seconds.max(1),
        per_parser.as_secs_f64()
    );

    let url_seeds: Vec<Vec<u8>> = vec![
        b"socks5://127.0.0.1:10808".to_vec(),
        b"socks5h://user%40corp:s3cr%3At@[::1]:1080/".to_vec(),
        b"http://alice:password@proxy.example.com:8080".to_vec(),
        b"socks5://bad:pass@not a url".to_vec(),
        Vec::new(),
    ];
    let tls_seeds: Vec<Vec<u8>> = vec![
        build_tls_seed("example.com", 0),
        build_tls_seed("pq.cloudflare.com", 2048),
        build_tls_seed("", 0),
        vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00],
    ];
    let http_seeds: Vec<Vec<u8>> = vec![
        b"GET /generate_204 HTTP/1.1\r\nUser-Agent: curl\r\nHost: cp.cloudflare.com:80\r\n\r\n"
            .to_vec(),
        b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n".to_vec(),
        b"POST /api HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: ex".to_vec(),
        b"SSH-2.0-OpenSSH_9.0\r\n".to_vec(),
    ];
    let reply_seeds: Vec<Vec<u8>> = vec![
        vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38],
        {
            let mut d = vec![0x05, 0x00, 0x00, 0x03, 11];
            d.extend_from_slice(b"example.com");
            d.extend_from_slice(&443u16.to_be_bytes());
            d
        },
        vec![0x05, 0x02],
        vec![0x01, 0x00],
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\npayload".to_vec(),
        b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n".to_vec(),
    ];
    let pkt_seeds: Vec<Vec<u8>> = vec![
        build_v4_syn_seed(5),
        build_v4_syn_seed(15),
        build_v6_syn_seed(),
        build_v4_udp_seed(),
    ];

    let mut total_iters: u64 = 0;

    total_iters += fuzz_one_parser(
        "parse_proxy_url",
        seed,
        per_parser,
        &mut rng,
        &url_seeds,
        4096,
        &mut buf,
        |data| {
            let s = String::from_utf8_lossy(data);
            let redacted = redact_url(&s);
            black_box(&redacted);
            if let Ok(parsed) = parse_proxy_url(&s) {
                if parsed.port == 0 || parsed.host.is_empty() {
                    return Err("parsed URL had zero port or empty host".into());
                }
                if parsed.credentials.is_some() {
                    let Ok(rp) = parse_proxy_url(&redacted) else {
                        return Err("redacted valid URL failed to re-parse".into());
                    };
                    let Some(rc) = rp.credentials else {
                        return Err("redacted valid URL lost credentials".into());
                    };
                    if rc.username != "***" || rc.password != "***" {
                        return Err("redact_url failed to mask credentials".into());
                    }
                }
                let (proxy, _) = parsed.into_proxy(None);
                black_box(proxy);
            }
            Ok(())
        },
    )?;

    total_iters += fuzz_one_parser(
        "parse_tls_sni",
        seed,
        per_parser,
        &mut rng,
        &tls_seeds,
        MAX_SNIFF_BYTES + 256,
        &mut buf,
        |data| {
            for st in [parse_tls_sni(data), inspect_buffer(data)] {
                if let ParseStatus::Found(ref dom) = st {
                    if dom.is_empty()
                        || dom.len() > 253
                        || !dom.contains('.')
                        || dom != &dom.to_ascii_lowercase()
                    {
                        return Err(format!("invalid sanitized TLS domain `{dom}`"));
                    }
                }
                black_box(st);
            }
            Ok(())
        },
    )?;

    total_iters += fuzz_one_parser(
        "parse_http_host",
        seed,
        per_parser,
        &mut rng,
        &http_seeds,
        MAX_SNIFF_BYTES + 256,
        &mut buf,
        |data| {
            for st in [parse_http_host(data), inspect_buffer(data)] {
                if let ParseStatus::Found(ref dom) = st {
                    if dom.is_empty()
                        || dom.len() > 253
                        || !dom.contains('.')
                        || dom != &dom.to_ascii_lowercase()
                    {
                        return Err(format!("invalid sanitized HTTP domain `{dom}`"));
                    }
                }
                black_box(st);
            }
            Ok(())
        },
    )?;

    total_iters += fuzz_one_parser(
        "socks5_http_replies",
        seed,
        per_parser,
        &mut rng,
        &reply_seeds,
        MAX_RESPONSE_HEADER_BYTES + 256,
        &mut buf,
        |data| {
            let _ = black_box(parse_method_reply(data, false));
            let _ = black_box(parse_method_reply(data, true));
            let _ = black_box(parse_userpass_reply(data));
            if let Ok(Some(consumed)) = parse_connect_reply(data) {
                if consumed > data.len() || consumed < 7 {
                    return Err(format!(
                        "SOCKS5 consumed={consumed} out of bounds for len={}",
                        data.len()
                    ));
                }
            }
            let _ = black_box(parse_connect_status_line(data));
            if let Ok(HttpConnectParse::Complete {
                status, leftover, ..
            }) = parse_connect_response(data)
            {
                if !(100..=999).contains(&status) || leftover.len() > data.len() {
                    return Err(format!("invalid HTTP CONNECT parse status={status}"));
                }
            }
            Ok(())
        },
    )?;

    total_iters += fuzz_one_parser(
        "packet_and_rst",
        seed,
        per_parser,
        &mut rng,
        &pkt_seeds,
        512,
        &mut buf,
        |data| {
            if let Some(len) = packet_wire_len(data) {
                if len > data.len() {
                    return Err(format!("packet_wire_len={len} exceeded len={}", data.len()));
                }
            }
            let _ = black_box(parse_ip_udp(data));
            if let Some(meta) = parse_ip_tcp(data) {
                if meta.total_len > data.len() || meta.total_len < meta.ip_hdr_len + 20 {
                    return Err("parse_ip_tcp total_len invariant violated".into());
                }
                if let Some(rst) = build_rst_from_syn(data) {
                    let Some(rm) = parse_ip_tcp(&rst) else {
                        return Err("synthesized RST failed to parse".into());
                    };
                    if !verify_checksums(&rst) {
                        return Err("synthesized RST failed checksum verification".into());
                    }
                    if rm.src_ip != meta.dst_ip
                        || rm.dst_ip != meta.src_ip
                        || rm.ack != meta.seq.wrapping_add(1)
                        || rm.flags != (TCP_FLAG_RST | TCP_FLAG_ACK)
                    {
                        return Err("synthesized RST header fields mismatch".into());
                    }
                }
                let mut copy = data.to_vec();
                if rewrite_client_to_relay(&mut copy, &meta, 40000).is_some() {
                    let Some(m2) = parse_ip_tcp(&copy) else {
                        return Err("rewritten client->relay failed to parse".into());
                    };
                    if m2.dst_port != 40000 {
                        return Err("rewritten client->relay dst_port mismatch".into());
                    }
                    let _ = recalc_checksums(&mut copy);
                    if !verify_checksums(&copy) {
                        return Err("recalc_checksums failed verification".into());
                    }
                }
                let mut copy2 = data.to_vec();
                if rewrite_relay_to_client(&mut copy2, &meta, 443).is_some() {
                    let Some(m3) = parse_ip_tcp(&copy2) else {
                        return Err("rewritten relay->client failed to parse".into());
                    };
                    if m3.src_port != 443 {
                        return Err("rewritten relay->client src_port mismatch".into());
                    }
                    let _ = recalc_checksums(&mut copy2);
                }
            }
            Ok(())
        },
    )?;

    println!(
        "FUZZ OK: {total_iters} total iterations across 5 parsers, 0 panics, 0 invariant errors"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn fuzz_one_parser<F>(
    name: &str,
    seed: u64,
    budget: Duration,
    rng: &mut FuzzRng,
    seeds: &[Vec<u8>],
    max_len: usize,
    buf: &mut Vec<u8>,
    mut check: F,
) -> Result<u64>
where
    F: FnMut(&[u8]) -> std::result::Result<(), String>,
{
    let start = Instant::now();
    let mut iters: u64 = 0;

    // First deterministically test every seed directly before mutating.
    for s in seeds {
        iters += 1;
        run_fuzz_case(name, seed, iters, s, &mut check)?;
    }

    while start.elapsed() < budget {
        for _ in 0..256 {
            iters += 1;
            mutate_bytes(rng, seeds, max_len, buf);
            run_fuzz_case(name, seed, iters, buf, &mut check)?;
        }
    }

    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let rate = (iters as f64) / elapsed;
    println!("  {name:<22} {iters:>10} iters in {elapsed:.3}s ({rate:>10.0} iter/s)");
    Ok(iters)
}

fn run_fuzz_case<F>(name: &str, seed: u64, iter: u64, input: &[u8], check: &mut F) -> Result<()>
where
    F: FnMut(&[u8]) -> std::result::Result<(), String>,
{
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| check(input)));
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(msg)) => {
            anyhow::bail!(
                "FUZZ INVARIANT FAILED parser={name} seed={seed:#x} iter={iter} reason={msg} input={}",
                hex_preview(input)
            );
        }
        Err(_) => {
            anyhow::bail!(
                "FUZZ PANIC parser={name} seed={seed:#x} iter={iter} input={}",
                hex_preview(input)
            );
        }
    }
}
