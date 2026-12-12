//! Headless AppRoute CLI (M1: mock proxies, proxy tester, config validator, relay benchmark;
//! M2 adds `run --config <path>` with the Windows WinDivert engine).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Parser, Subcommand};
use pb_core::{AppEntry, Config, DomainMode, Interceptor, Proxy, ProxyKind, Target};
use pb_intercept::{MockConnOutcome, MockInterceptor};
use pb_proxy::mock_server::{start_mock_http_connect, start_mock_socks5};
use pb_proxy::{parse_proxy_url, redact_url, test_proxy, ProxyCredentials, ProxyEndpoint};
use pb_relay::{Engine, InMemoryCredentials};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::info;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "pb-cli", about = "AppRoute headless CLI & testing tools")]
struct Cli {
    #[arg(long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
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
    /// Validate an AppRoute JSON config file.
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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cli.log_level)),
        )
        .with_target(false)
        .init();

    match cli.cmd {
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

async fn run_bench(megabytes: usize) -> Result<()> {
    let total_bytes: u64 = (megabytes.max(1) as u64) * 1024 * 1024;

    // Local high-speed generator server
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
