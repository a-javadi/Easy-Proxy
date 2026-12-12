//! Dual-stack async TCP relay (Section 9.1).
//!
//! - Accepts redirected connections on `0.0.0.0:0` (and optional `[::]:0`).
//! - Strictly verifies `(local_ip, peer_ip, peer_port)` against `FlowTable` (closes unknown peers).
//! - Enforces concurrency limit via a `Semaphore`.
//! - Performs optional read-only domain sniffing (SNI / HTTP Host) and replays peeked bytes.
//! - Dials upstream SOCKS5 or HTTP CONNECT proxy; resets client (`SO_LINGER(0)`) on failure when `fail_closed`.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use chrono::Utc;
use pb_core::{
    Config, ConnEvent, ConnState, DomainMode, Event, EventSink, FlowTable, RelayPeerKey, Target,
};
use pb_proxy::{connect_via_proxy, ProxyCredentials, ProxyEndpoint, ProxyTarget};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::engine::CredentialStore;
use crate::sniff::sniff_domain;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_connections: usize,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub bind_ipv6: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            bind_ipv6: true,
        }
    }
}

#[derive(Default)]
pub struct RelayStats {
    pub total_connections: AtomicU64,
    pub active_connections: AtomicU64,
    pub unauthorized_rejected: AtomicU64,
    pub concurrency_rejected: AtomicU64,
    pub upstream_failed: AtomicU64,
    pub total_bytes_up: AtomicU64,
    pub total_bytes_down: AtomicU64,
}

pub struct RelayServer {
    listener_v4: TcpListener,
    listener_v6: Option<TcpListener>,
    port_v4: u16,
    port_v6: Option<u16>,
    flows: Arc<FlowTable>,
    config: Arc<ArcSwap<Config>>,
    credentials: Arc<dyn CredentialStore>,
    events: EventSink,
    relay_cfg: RelayConfig,
    stats: Arc<RelayStats>,
}

impl RelayServer {
    pub async fn bind(
        flows: Arc<FlowTable>,
        config: Arc<ArcSwap<Config>>,
        credentials: Arc<dyn CredentialStore>,
        events: EventSink,
        relay_cfg: RelayConfig,
        stats: Arc<RelayStats>,
    ) -> Result<Self> {
        let listener_v4 = TcpListener::bind("0.0.0.0:0")
            .await
            .context("failed to bind IPv4 relay listener on 0.0.0.0:0")?;
        let port_v4 = listener_v4
            .local_addr()
            .context("failed to query IPv4 relay local_addr")?
            .port();

        let (listener_v6, port_v6) = if relay_cfg.bind_ipv6 {
            match bind_ipv6_only() {
                Ok(l) => {
                    let p = l.local_addr().ok().map(|a| a.port());
                    (Some(l), p)
                }
                Err(err) => {
                    warn!(error = %err, "IPv6 relay listener unavailable; continuing IPv4-only");
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        Ok(Self {
            listener_v4,
            listener_v6,
            port_v4,
            port_v6,
            flows,
            config,
            credentials,
            events,
            relay_cfg,
            stats,
        })
    }

    pub fn port_v4(&self) -> u16 {
        self.port_v4
    }

    pub fn port_v6(&self) -> Option<u16> {
        self.port_v6
    }

    pub async fn run(self, shutdown: watch::Receiver<bool>) {
        let sem = Arc::new(Semaphore::new(self.relay_cfg.max_connections.max(1)));
        let shared = Arc::new(RelayCtx {
            flows: self.flows,
            config: self.config,
            credentials: self.credentials,
            events: self.events,
            relay_cfg: self.relay_cfg,
            stats: self.stats,
            sem,
        });

        let v6_task = self.listener_v6.map(|l6| {
            let ctx = Arc::clone(&shared);
            let rx = shutdown.clone();
            tokio::spawn(accept_loop(l6, ctx, rx))
        });

        accept_loop(self.listener_v4, shared, shutdown.clone()).await;
        if let Some(t) = v6_task {
            let _ = t.await;
        }
        let _ = shutdown.borrow();
    }
}

struct RelayCtx {
    flows: Arc<FlowTable>,
    config: Arc<ArcSwap<Config>>,
    credentials: Arc<dyn CredentialStore>,
    events: EventSink,
    relay_cfg: RelayConfig,
    stats: Arc<RelayStats>,
    sem: Arc<Semaphore>,
}

async fn accept_loop(
    listener: TcpListener,
    ctx: Arc<RelayCtx>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer_addr)) => {
                        let Ok(permit) = Arc::clone(&ctx.sem).try_acquire_owned() else {
                            ctx.stats.concurrency_rejected.fetch_add(1, Ordering::Relaxed);
                            ctx.events.emit(Event::Warning(format!(
                                "Relay concurrency limit ({}) exceeded; rejecting connection from {peer_addr}",
                                ctx.relay_cfg.max_connections
                            )));
                            reset_and_drop(stream);
                            continue;
                        };
                        let ctx_c = Arc::clone(&ctx);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, peer_addr, ctx_c).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "relay accept error");
                    }
                }
            }
        }
    }
}

async fn handle_connection(mut client: TcpStream, peer_addr: SocketAddr, ctx: Arc<RelayCtx>) {
    let Ok(local_addr) = client.local_addr() else {
        return;
    };

    let key = RelayPeerKey {
        local_ip: local_addr.ip(),
        peer_ip: peer_addr.ip(),
        peer_port: peer_addr.port(),
    };

    // Security check (Section 8.4 & 13.3): strictly reject unknown flows or mismatched local IP.
    let Some(flow) = ctx.flows.by_relay_peer(&key) else {
        ctx.stats
            .unauthorized_rejected
            .fetch_add(1, Ordering::Relaxed);
        debug!(peer = %peer_addr, local = %local_addr, "rejected unknown peer on relay port");
        reset_and_drop(client);
        return;
    };

    configure_tcp(&client);
    flow.mark_established(ctx.flows.now_ms());
    ctx.stats.total_connections.fetch_add(1, Ordering::Relaxed);
    ctx.stats.active_connections.fetch_add(1, Ordering::Relaxed);

    let cfg = ctx.config.load();
    let orig_dst = flow.orig_dst();
    let target_enum = Target::Proxy(flow.proxy_id);

    // 1. Optional read-only domain sniffing (SNI / HTTP Host)
    let sniffed = if cfg.settings.domain_mode == DomainMode::Auto {
        sniff_domain(
            &mut client,
            orig_dst.port(),
            Duration::from_millis(u64::from(cfg.settings.sniff_timeout_ms)),
            &cfg.settings.sniff_skip_ports,
        )
        .await
    } else {
        crate::sniff::SniffResult {
            domain: None,
            peeked: Vec::new(),
        }
    };

    let proxy_target = match &sniffed.domain {
        Some(domain) => ProxyTarget::Domain(domain.clone(), orig_dst.port()),
        None => ProxyTarget::Ip(orig_dst),
    };

    // Emit Opened event
    ctx.events.emit(Event::Connection(ConnEvent {
        id: flow.id,
        ts: Utc::now(),
        pid: flow.pid,
        app_id: Some(flow.app_id),
        exe: flow.exe.clone(),
        dst: orig_dst,
        domain: sniffed.domain.clone(),
        target: target_enum,
        state: ConnState::Opened,
        bytes_up: 0,
        bytes_down: 0,
        error: None,
    }));

    // 2. Resolve upstream proxy endpoint
    let endpoint = resolve_proxy_endpoint(&cfg, flow.proxy_id, ctx.credentials.as_ref());
    let Some(endpoint) = endpoint else {
        ctx.stats.upstream_failed.fetch_add(1, Ordering::Relaxed);
        ctx.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
        emit_failed(
            &ctx.events,
            &flow,
            orig_dst,
            sniffed.domain,
            "configured proxy not found",
        );
        if cfg.settings.fail_closed {
            reset_and_drop(client);
        }
        return;
    };

    // 3. Connect through upstream proxy
    let mut upstream = match connect_via_proxy(
        &endpoint,
        &proxy_target,
        ctx.relay_cfg.connect_timeout,
        ctx.relay_cfg.handshake_timeout,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            ctx.stats.upstream_failed.fetch_add(1, Ordering::Relaxed);
            ctx.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
            emit_failed(
                &ctx.events,
                &flow,
                orig_dst,
                sniffed.domain,
                &err.to_string(),
            );
            // Fail-closed (Section 9.1): send TCP RST to client; NEVER fall back to direct!
            if cfg.settings.fail_closed {
                reset_and_drop(client);
            }
            return;
        }
    };

    // 4. Replay sniffed bytes unchanged
    let mut bytes_up = 0u64;
    if !sniffed.peeked.is_empty() {
        if let Err(err) = upstream.write_all(&sniffed.peeked).await {
            ctx.stats.upstream_failed.fetch_add(1, Ordering::Relaxed);
            ctx.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
            emit_failed(
                &ctx.events,
                &flow,
                orig_dst,
                sniffed.domain,
                &format!("replay write failed: {err}"),
            );
            reset_and_drop(client);
            return;
        }
        bytes_up += sniffed.peeked.len() as u64;
    }

    // 5. Bidirectional copy with half-close support
    let copy_res = copy_bidirectional(&mut client, &mut upstream).await;
    ctx.stats.active_connections.fetch_sub(1, Ordering::Relaxed);

    match copy_res {
        Ok((up, down)) => {
            bytes_up += up;
            ctx.stats
                .total_bytes_up
                .fetch_add(bytes_up, Ordering::Relaxed);
            ctx.stats
                .total_bytes_down
                .fetch_add(down, Ordering::Relaxed);
            flow.mark_closing(ctx.flows.now_ms());
            ctx.events.emit(Event::Connection(ConnEvent {
                id: flow.id,
                ts: Utc::now(),
                pid: flow.pid,
                app_id: Some(flow.app_id),
                exe: flow.exe.clone(),
                dst: orig_dst,
                domain: sniffed.domain,
                target: target_enum,
                state: ConnState::Closed,
                bytes_up,
                bytes_down: down,
                error: None,
            }));
        }
        Err(err) => {
            flow.mark_rst(ctx.flows.now_ms());
            ctx.events.emit(Event::Connection(ConnEvent {
                id: flow.id,
                ts: Utc::now(),
                pid: flow.pid,
                app_id: Some(flow.app_id),
                exe: flow.exe.clone(),
                dst: orig_dst,
                domain: sniffed.domain,
                target: target_enum,
                state: ConnState::Closed,
                bytes_up,
                bytes_down: 0,
                error: Some(err.to_string()),
            }));
        }
    }
}

fn resolve_proxy_endpoint(
    cfg: &Config,
    proxy_id: Uuid,
    credentials: &dyn CredentialStore,
) -> Option<ProxyEndpoint> {
    let p = cfg.proxies.iter().find(|p| p.id == proxy_id)?;
    let creds = p.username.as_ref().map(|u| {
        let pass = p
            .credential_key
            .as_deref()
            .and_then(|k| credentials.get_password(k))
            .unwrap_or_default();
        ProxyCredentials {
            username: u.clone(),
            password: pass,
        }
    });
    Some(ProxyEndpoint {
        kind: p.kind,
        host: p.host.clone(),
        port: p.port,
        credentials: creds,
    })
}

fn emit_failed(
    events: &EventSink,
    flow: &pb_core::FlowEntry,
    orig_dst: SocketAddr,
    domain: Option<String>,
    err: &str,
) {
    events.emit(Event::Connection(ConnEvent {
        id: flow.id,
        ts: Utc::now(),
        pid: flow.pid,
        app_id: Some(flow.app_id),
        exe: flow.exe.clone(),
        dst: orig_dst,
        domain,
        target: Target::Proxy(flow.proxy_id),
        state: ConnState::Failed,
        bytes_up: 0,
        bytes_down: 0,
        error: Some(err.to_string()),
    }));
}

fn bind_ipv6_only() -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

fn configure_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
}

/// Forces an immediate TCP RST (`SO_LINGER = 0`) when dropping a client connection on fail-closed error.
fn reset_and_drop(stream: TcpStream) {
    let sock = SockRef::from(&stream);
    let _ = sock.set_linger(Some(Duration::ZERO));
    drop(stream);
}

/// Helper to check whether `ip` is IPv4 or IPv6 (re-exported for clarity).
#[allow(dead_code)]
fn _ip_is_v6(ip: IpAddr) -> bool {
    ip.is_ipv6()
}
