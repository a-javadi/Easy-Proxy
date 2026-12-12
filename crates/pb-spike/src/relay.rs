//! M0 direct TCP relay.
//!
//! Accepts reflected connections on `0.0.0.0:0`, verifies `(local_ip, peer_ip, peer_port)`
//! against the shared `FlowTable` (immediately closing unknown peers), and forwards bytes
//! straight to the original destination `(D_ip, D_port)`.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::flow::{FlowTable, RelayPeerKey};

#[derive(Default)]
pub struct RelayStats {
    pub accepted: AtomicU64,
    pub unauthorized_rejected: AtomicU64,
    pub upstream_failed: AtomicU64,
    pub completed: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

pub struct RelayServer {
    listener: TcpListener,
    port: u16,
    flows: Arc<FlowTable>,
    stats: Arc<RelayStats>,
}

impl RelayServer {
    pub async fn bind(flows: Arc<FlowTable>, stats: Arc<RelayStats>) -> Result<Self> {
        let listener = TcpListener::bind("0.0.0.0:0")
            .await
            .context("failed to bind M0 relay listener on 0.0.0.0:0")?;
        let port = listener
            .local_addr()
            .context("failed to read relay local_addr")?
            .port();
        Ok(Self {
            listener,
            port,
            flows,
            stats,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        info!(relay_port = self.port, "M0 relay listening on 0.0.0.0");

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("M0 relay stopping accept loop");
                        break;
                    }
                }
                res = self.listener.accept() => {
                    match res {
                        Ok((stream, peer_addr)) => {
                            let flows = Arc::clone(&self.flows);
                            let stats = Arc::clone(&self.stats);
                            tokio::spawn(async move {
                                handle_connection(stream, peer_addr, flows, stats).await;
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
}

async fn handle_connection(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    flows: Arc<FlowTable>,
    stats: Arc<RelayStats>,
) {
    let local_addr = match client.local_addr() {
        Ok(addr) => addr,
        Err(err) => {
            warn!(error = %err, "failed to get local_addr on accepted socket");
            return;
        }
    };

    let (local_ip, peer_ip) = match (local_addr.ip(), peer_addr.ip()) {
        (IpAddr::V4(l), IpAddr::V4(p)) => (l, p),
        _ => {
            stats.unauthorized_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    let key = RelayPeerKey {
        local_ip,
        peer_ip,
        peer_port: peer_addr.port(),
    };

    // Security check (Section 8.4 & 13.3): strictly reject unknown flows or mismatched local IP.
    let Some(flow) = flows.by_relay_peer(&key) else {
        stats.unauthorized_rejected.fetch_add(1, Ordering::Relaxed);
        warn!(
            peer = %peer_addr,
            local = %local_addr,
            "rejected unauthorized connection not present in flow table"
        );
        return;
    };

    stats.accepted.fetch_add(1, Ordering::Relaxed);
    flow.mark_established(flows.now_ms());

    let orig_dst = SocketAddr::from((flow.dst_ip, flow.dst_port));
    info!(
        pid = flow.pid,
        exe = %flow.exe,
        dst = %orig_dst,
        client_port = flow.client_port,
        "RELAY FLOW ACCEPTED"
    );

    configure_tcp(&client);

    let mut upstream = match timeout(Duration::from_secs(10), TcpStream::connect(orig_dst)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            stats.upstream_failed.fetch_add(1, Ordering::Relaxed);
            warn!(pid = flow.pid, exe = %flow.exe, dst = %orig_dst, error = %err, "upstream connect failed");
            return;
        }
        Err(_) => {
            stats.upstream_failed.fetch_add(1, Ordering::Relaxed);
            warn!(pid = flow.pid, exe = %flow.exe, dst = %orig_dst, "upstream connect timed out");
            return;
        }
    };

    configure_tcp(&upstream);

    match copy_bidirectional(&mut client, &mut upstream).await {
        Ok((up, down)) => {
            stats.bytes_up.fetch_add(up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(down, Ordering::Relaxed);
            stats.completed.fetch_add(1, Ordering::Relaxed);
            debug!(
                pid = flow.pid,
                exe = %flow.exe,
                dst = %orig_dst,
                bytes_up = up,
                bytes_down = down,
                "relay flow closed cleanly"
            );
        }
        Err(err) => {
            debug!(
                pid = flow.pid,
                exe = %flow.exe,
                dst = %orig_dst,
                error = %err,
                "relay flow ended with io error"
            );
        }
    }
}

fn configure_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
}
