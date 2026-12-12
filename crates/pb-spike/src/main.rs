//! Milestone M0 go/no-go spike: proves WinDivert per-process TCP reflection,
//! fast-fail RST blocking, Windows Firewall compatibility, and watchdog recovery.

mod flow;
mod packet;
mod procinfo;
mod relay;
mod watchdog;
#[cfg(windows)]
mod windivert_ffi;

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "pb-spike",
    about = "AppRoute Milestone M0 spike: WinDivert per-process TCP reflection & RST block"
)]
struct Args {
    /// Executable name or full path to redirect through the M0 relay (repeatable).
    /// Example: --redirect curl-proxied.exe --redirect raw-http-test.exe
    #[arg(long = "redirect")]
    redirect: Vec<String>,

    /// Executable name or full path to reject immediately with TCP RST (repeatable).
    /// Example: --block curl-blocked.exe
    #[arg(long = "block")]
    block: Vec<String>,

    /// Number of WinDivert NETWORK worker threads.
    #[arg(long, default_value_t = 2)]
    threads: usize,

    /// Debug flag for Scenario S8: deliberately stall worker 0 after N seconds to verify watchdog.
    #[arg(long)]
    simulate_stall_after_secs: Option<u64>,

    /// Optional auto-stop duration in seconds (useful for automated test scripts).
    #[arg(long)]
    duration_secs: Option<u64>,

    /// Log level filter (error, warn, info, debug, trace).
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&args.log_level)),
        )
        .with_target(false)
        .init();

    #[cfg(windows)]
    {
        windows_app::run(args).await
    }

    #[cfg(not(windows))]
    {
        let _ = args;
        anyhow::bail!("pb-spike requires Windows (WinDivert). Run `cargo test` for cross-platform unit tests.");
    }
}

#[cfg(windows)]
mod windows_app {
    use std::collections::HashSet;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use dashmap::DashMap;
    use tokio::sync::watch;
    use tracing::{debug, error, info, warn};

    use crate::flow::{ClientFlowKey, FlowTable, PendingSynQueue, RelayPeerKey, SocketPidKey};
    use crate::packet::{
        build_rst_from_syn, is_bypass_ipv4, parse_ipv4_tcp, rewrite_client_to_relay,
        rewrite_relay_to_client, IPPROTO_TCP,
    };
    use crate::procinfo::{exe_basename, exe_path_for_pid, lookup_tcp_v4_pid, normalize_exe_path};
    use crate::relay::{RelayServer, RelayStats};
    use crate::watchdog::{WatchdogHandle, WatchdogState};
    use crate::windivert_ffi::{
        socket_addr_to_ip, WinDivertAddress, WinDivertHandle, WinDivertLib, ERROR_NO_DATA,
        ERROR_OPERATION_ABORTED, WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_FLAG_RECV_ONLY,
        WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_NETWORK, WINDIVERT_LAYER_SOCKET, WINDIVERT_MTU_MAX,
        WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
    };
    use crate::Args;

    const BATCH_MAX: usize = 16;
    const SOCKET_BATCH_MAX: usize = 64;
    const PENDING_SYN_CAP: usize = 512;
    const PENDING_SYN_TIMEOUT: Duration = Duration::from_millis(50);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Action {
        Direct,
        Block,
        Redirect,
    }

    #[derive(Default)]
    struct InterceptStats {
        packets_total: AtomicU64,
        fast_path_batches: AtomicU64,
        flows_redirected: AtomicU64,
        flows_blocked: AtomicU64,
        pending_parked: AtomicU64,
        pending_resolved_by_event: AtomicU64,
        pending_resolved_by_table: AtomicU64,
        pending_unknown_direct: AtomicU64,
        socket_connect_events: AtomicU64,
    }

    struct Matcher {
        own_pid: u32,
        redirect_targets: HashSet<String>,
        block_targets: HashSet<String>,
        pid_exe_cache: DashMap<u32, Option<String>>,
    }

    impl Matcher {
        fn new(redirect: &[String], block: &[String]) -> Self {
            Self {
                own_pid: std::process::id(),
                redirect_targets: redirect.iter().map(|s| normalize_exe_path(s)).collect(),
                block_targets: block.iter().map(|s| normalize_exe_path(s)).collect(),
                pid_exe_cache: DashMap::new(),
            }
        }

        fn resolve_exe(&self, pid: u32) -> Option<String> {
            if let Some(entry) = self.pid_exe_cache.get(&pid) {
                return entry.value().clone();
            }
            let path = exe_path_for_pid(pid).map(|p| normalize_exe_path(&p));
            self.pid_exe_cache.insert(pid, path.clone());
            path
        }

        fn decide(&self, pid: u32) -> (Action, String) {
            if pid == 0 || pid == self.own_pid {
                return (Action::Direct, String::new());
            }
            let Some(norm_path) = self.resolve_exe(pid) else {
                return (Action::Direct, String::new());
            };
            let base = exe_basename(&norm_path);
            if self.block_targets.contains(&norm_path) || self.block_targets.contains(&base) {
                return (Action::Block, base);
            }
            if self.redirect_targets.contains(&norm_path) || self.redirect_targets.contains(&base) {
                return (Action::Redirect, base);
            }
            (Action::Direct, base)
        }
    }

    struct Shared {
        wd_lib: Arc<WinDivertLib>,
        net_handle: Arc<WinDivertHandle>,
        sock_handle: Arc<WinDivertHandle>,
        relay_port: u16,
        matcher: Matcher,
        flows: Arc<FlowTable>,
        pid_map: DashMap<SocketPidKey, (u32, Instant)>,
        pending_syns: PendingSynQueue<WinDivertAddress>,
        stats: InterceptStats,
        relay_stats: Arc<RelayStats>,
        stop_flag: AtomicBool,
    }

    pub async fn run(args: Args) -> Result<()> {
        let wd_lib = WinDivertLib::load_default()
            .context("could not load WinDivert.dll; place WinDivert.dll and WinDivert64.sys next to the binary")?;

        let flows = Arc::new(FlowTable::new(16_384));
        let relay_stats = Arc::new(RelayStats::default());
        let relay = RelayServer::bind(Arc::clone(&flows), Arc::clone(&relay_stats)).await?;
        let relay_port = relay.port();

        // Open SOCKET layer first so CONNECT events are captured before NETWORK starts diverting SYNs.
        let sock_filter = "event == CONNECT and !loopback and ip and tcp";
        let sock_handle = Arc::new(
            wd_lib
                .open(
                    sock_filter,
                    WINDIVERT_LAYER_SOCKET,
                    100,
                    WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
                )
                .context("failed to open WinDivert SOCKET handle")?,
        );

        let net_filter = "outbound and !loopback and ip and tcp";
        let net_handle = Arc::new(
            wd_lib
                .open(net_filter, WINDIVERT_LAYER_NETWORK, 0, 0)
                .context("failed to open WinDivert NETWORK handle")?,
        );

        // Configure bounded WinDivert queues (Section 8.9).
        for (name, h) in [("SOCKET", &sock_handle), ("NETWORK", &net_handle)] {
            if let Err(err) = h.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 4096) {
                warn!(handle = name, error = %err, "failed to set QUEUE_LENGTH");
            }
            if let Err(err) = h.set_param(WINDIVERT_PARAM_QUEUE_TIME, 1000) {
                warn!(handle = name, error = %err, "failed to set QUEUE_TIME");
            }
            if let Err(err) = h.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 4 * 1024 * 1024) {
                warn!(handle = name, error = %err, "failed to set QUEUE_SIZE");
            }
        }

        info!(
            own_pid = std::process::id(),
            relay_port,
            threads = args.threads,
            redirect = ?args.redirect,
            block = ?args.block,
            "M0 spike started (WinDivert SOCKET + NETWORK handles open)"
        );

        let shared = Arc::new(Shared {
            wd_lib,
            net_handle: Arc::clone(&net_handle),
            sock_handle: Arc::clone(&sock_handle),
            relay_port,
            matcher: Matcher::new(&args.redirect, &args.block),
            flows: Arc::clone(&flows),
            pid_map: DashMap::new(),
            pending_syns: PendingSynQueue::new(PENDING_SYN_CAP, PENDING_SYN_TIMEOUT),
            stats: InterceptStats::default(),
            relay_stats: Arc::clone(&relay_stats),
            stop_flag: AtomicBool::new(false),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Spawn relay task
        let relay_task = tokio::spawn(relay.run(shutdown_rx.clone()));

        // Spawn flow sweeper & firewall-suspect detector task
        let shared_bg = Arc::clone(&shared);
        let mut bg_shutdown = shutdown_rx.clone();
        let bg_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            let mut first_redirect_at: Option<Instant> = None;
            let mut warned_firewall = false;

            loop {
                tokio::select! {
                    _ = bg_shutdown.changed() => {
                        if *bg_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        shared_bg.flows.sweep_expired(
                            Duration::from_secs(30),
                            Duration::from_secs(300),
                            Duration::from_secs(5),
                        );
                        // Prune old PID cache entries (> 30s)
                        let now = Instant::now();
                        shared_bg.pid_map.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(30));

                        // Firewall suspect detection (Section 8.10)
                        let redirected = shared_bg.stats.flows_redirected.load(Ordering::Relaxed);
                        let accepted = shared_bg.relay_stats.accepted.load(Ordering::Relaxed);
                        if redirected > 0 && accepted == 0 {
                            let start = *first_redirect_at.get_or_insert(now);
                            if !warned_firewall && now.duration_since(start) >= Duration::from_secs(3) {
                                warned_firewall = true;
                                warn!(
                                    redirected,
                                    "FIREWALL SUSPECTED: SYNs were redirected but the local relay accepted 0 connections after 3s. Windows Defender Firewall may be blocking inbound reflected packets to pb-spike.exe."
                                );
                            }
                        }
                    }
                }
            }
        });

        // Spawn watchdog (Section 8.9)
        let num_workers = args.threads.max(1);
        let wd_state = Arc::new(WatchdogState::new(num_workers));
        let net_for_wd = Arc::clone(&net_handle);
        let sock_for_wd = Arc::clone(&sock_handle);
        let shared_for_wd = Arc::clone(&shared);
        let shutdown_tx_wd = shutdown_tx.clone();
        let watchdog = WatchdogHandle::spawn(
            Arc::clone(&wd_state),
            Duration::from_millis(250),
            Duration::from_secs(2),
            move |_worker, _ms| {
                shared_for_wd.stop_flag.store(true, Ordering::Release);
                net_for_wd.shutdown();
                sock_for_wd.shutdown();
                let _ = shutdown_tx_wd.send(true);
            },
        )?;

        // Spawn SOCKET-layer event reader thread
        let shared_sock = Arc::clone(&shared);
        let sock_thread = thread::Builder::new()
            .name("wd-socket".into())
            .spawn(move || socket_loop(shared_sock))?;

        // Spawn pending-SYN expiry / GetExtendedTcpTable fallback thread
        let shared_pending = Arc::clone(&shared);
        let pending_thread = thread::Builder::new()
            .name("wd-pending-syn".into())
            .spawn(move || pending_syn_timer_loop(shared_pending))?;

        // Spawn NETWORK worker threads
        let mut net_threads = Vec::with_capacity(num_workers);
        for worker_idx in 0..num_workers {
            let shared_w = Arc::clone(&shared);
            let wd_w = Arc::clone(&wd_state);
            let stall_after = if worker_idx == 0 {
                args.simulate_stall_after_secs.map(Duration::from_secs)
            } else {
                None
            };
            let handle = thread::Builder::new()
                .name(format!("wd-net-{worker_idx}"))
                .spawn(move || network_worker_loop(worker_idx, shared_w, wd_w, stall_after))?;
            net_threads.push(handle);
        }

        // Wait for Ctrl+C, duration expiry, or watchdog trip
        let mut wd_rx = shutdown_rx.clone();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Ctrl+C received, shutting down gracefully...");
            }
            _ = wd_rx.changed() => {
                if *wd_rx.borrow() {
                    error!("Shutdown triggered by watchdog!");
                }
            }
            _ = async {
                match args.duration_secs {
                    Some(secs) => tokio::time::sleep(Duration::from_secs(secs)).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                info!("Requested duration elapsed, shutting down...");
            }
        }

        // Graceful shutdown order (Section 14):
        // 1. Stop WinDivert handles so no new packets are captured.
        shared.stop_flag.store(true, Ordering::Release);
        net_handle.shutdown();
        sock_handle.shutdown();
        let _ = shutdown_tx.send(true);

        // 2. Stop watchdog & join threads (skip joining a deliberately stalled worker if watchdog tripped).
        watchdog.stop();
        let _ = sock_thread.join();
        let _ = pending_thread.join();
        if !wd_state.is_tripped() {
            for t in net_threads {
                let _ = t.join();
            }
        } else {
            warn!("Watchdog tripped: skipping join on stalled worker thread; closing handles now");
        }

        // 3. Close handles & await async tasks.
        net_handle.close();
        sock_handle.close();
        let _ = relay_task.await;
        let _ = bg_task.await;

        print_summary(&shared, wd_state.is_tripped());
        if wd_state.is_tripped() {
            // Ensure a deliberately stalled debug worker doesn't keep the process alive.
            std::process::exit(0);
        }
        Ok(())
    }

    fn socket_loop(shared: Arc<Shared>) {
        let mut addrs = [WinDivertAddress::default(); SOCKET_BATCH_MAX];
        while !shared.stop_flag.load(Ordering::Acquire) {
            match shared.sock_handle.recv_socket_events(&mut addrs) {
                Ok(count) => {
                    let now = Instant::now();
                    for addr in &addrs[..count] {
                        if addr.event() != WINDIVERT_EVENT_SOCKET_CONNECT {
                            continue;
                        }
                        let sock = addr.socket();
                        if sock.protocol != IPPROTO_TCP {
                            continue;
                        }
                        let IpAddr::V4(remote_ip) = socket_addr_to_ip(sock.remote_addr) else {
                            continue;
                        };
                        let key = SocketPidKey {
                            local_port: sock.local_port,
                            remote_ip,
                            remote_port: sock.remote_port,
                            proto: IPPROTO_TCP,
                        };
                        shared
                            .stats
                            .socket_connect_events
                            .fetch_add(1, Ordering::Relaxed);
                        shared.pid_map.insert(key, (sock.process_id, now));
                        // Pre-warm exe path resolution off the NETWORK hot path.
                        if sock.process_id != 0 && sock.process_id != shared.matcher.own_pid {
                            let _ = shared.matcher.resolve_exe(sock.process_id);
                        }

                        // Immediately release any SYNs parked waiting for this CONNECT event.
                        let parked = shared.pending_syns.take_for_key(&key);
                        for mut item in parked {
                            shared
                                .stats
                                .pending_resolved_by_event
                                .fetch_add(1, Ordering::Relaxed);
                            dispatch_syn_with_pid(
                                &shared,
                                &mut item.packet,
                                &mut item.addr,
                                sock.process_id,
                            );
                        }
                    }
                }
                Err(code) if code == ERROR_NO_DATA || code == ERROR_OPERATION_ABORTED => {
                    break;
                }
                Err(code) => {
                    if shared.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    warn!(win32_error = code, "WinDivert SOCKET recv error");
                }
            }
        }
        debug!("SOCKET event thread exited");
    }

    fn pending_syn_timer_loop(shared: Arc<Shared>) {
        while !shared.stop_flag.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(10));
            let expired = shared.pending_syns.drain_expired(Instant::now());
            for mut item in expired {
                // Re-check pid_map first, then fall back to GetExtendedTcpTable.
                let pid = shared
                    .pid_map
                    .get(&item.key)
                    .map(|e| e.value().0)
                    .or_else(|| {
                        let found = lookup_tcp_v4_pid(
                            item.key.local_port,
                            item.key.remote_ip,
                            item.key.remote_port,
                        );
                        if found.is_some() {
                            shared
                                .stats
                                .pending_resolved_by_table
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        found
                    });

                if let Some(pid) = pid {
                    dispatch_syn_with_pid(&shared, &mut item.packet, &mut item.addr, pid);
                } else {
                    shared
                        .stats
                        .pending_unknown_direct
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(key = ?item.key, "SYN PID unknown after deadline; passing Direct");
                    let _ = shared.net_handle.send_one(&item.packet, &item.addr);
                }
            }
        }
        debug!("Pending-SYN timer thread exited");
    }

    fn network_worker_loop(
        worker_idx: usize,
        shared: Arc<Shared>,
        watchdog: Arc<WatchdogState>,
        stall_after: Option<Duration>,
    ) {
        let start = Instant::now();
        let mut stalled_once = false;

        // Allocate reusable per-worker buffers once (zero per-packet heap allocation on hot path).
        let mut pkt_buf = vec![0u8; BATCH_MAX * WINDIVERT_MTU_MAX];
        let mut addrs = [WinDivertAddress::default(); BATCH_MAX];
        let mut out_buf = Vec::with_capacity(BATCH_MAX * 2048);
        let mut out_addrs = Vec::with_capacity(BATCH_MAX);

        while !shared.stop_flag.load(Ordering::Acquire) {
            watchdog.mark_idle(worker_idx);
            let recv_res = shared.net_handle.recv_batch(&mut pkt_buf, &mut addrs);
            watchdog.mark_busy(worker_idx);

            if let Some(after) = stall_after {
                if !stalled_once && start.elapsed() >= after {
                    stalled_once = true;
                    warn!(
                        worker = worker_idx,
                        "DEBUG: deliberately stalling worker for 10s to test watchdog (Scenario S8)"
                    );
                    thread::sleep(Duration::from_secs(10));
                }
            }

            let (recv_len, count) = match recv_res {
                Ok(v) => v,
                Err(code) if code == ERROR_NO_DATA || code == ERROR_OPERATION_ABORTED => break,
                Err(code) => {
                    if shared.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    warn!(
                        worker = worker_idx,
                        win32_error = code,
                        "WinDivert NETWORK recv error"
                    );
                    continue;
                }
            };
            if count == 0 {
                continue;
            }

            shared
                .stats
                .packets_total
                .fetch_add(count as u64, Ordering::Relaxed);

            // Fast-path check: inspect batch; if every packet is untouched Direct, re-inject the
            // entire batch in place with 0 copies and 0 checksum recalculations!
            let mut all_untouched = true;
            let mut offset = 0usize;
            let mut slices: [(usize, usize); BATCH_MAX] = [(0, 0); BATCH_MAX];
            let mut valid_count = 0usize;

            for slot in slices.iter_mut().take(count) {
                if offset >= recv_len {
                    break;
                }
                let pkt_len = if count == 1 {
                    recv_len
                } else {
                    if offset + 4 > recv_len {
                        all_untouched = false;
                        break;
                    }
                    let ip_len = usize::from(u16::from_be_bytes([
                        pkt_buf[offset + 2],
                        pkt_buf[offset + 3],
                    ]));
                    if ip_len < 20 || offset + ip_len > recv_len {
                        all_untouched = false;
                        break;
                    }
                    ip_len
                };
                *slot = (offset, pkt_len);
                valid_count += 1;

                let pkt = &pkt_buf[offset..offset + pkt_len];
                if packet_needs_handling(&shared, pkt) {
                    all_untouched = false;
                }
                offset += pkt_len;
            }

            if all_untouched && valid_count == count {
                shared
                    .stats
                    .fast_path_batches
                    .fetch_add(1, Ordering::Relaxed);
                if let Err(code) = shared
                    .net_handle
                    .send_batch(&pkt_buf[..recv_len], &addrs[..count])
                {
                    if !shared.stop_flag.load(Ordering::Acquire) {
                        debug!(win32_error = code, "fast-path send_batch failed");
                    }
                }
                continue;
            }

            // Slow path: process each packet in the batch individually and pack outputs.
            out_buf.clear();
            out_addrs.clear();

            for i in 0..valid_count {
                let (start_off, len) = slices[i];
                let pkt = &mut pkt_buf[start_off..start_off + len];
                let mut addr = addrs[i];

                match process_outbound_packet(&shared, pkt, &mut addr) {
                    PacketOutcome::SendModified => {
                        shared.wd_lib.calc_checksums(pkt, &mut addr);
                        out_buf.extend_from_slice(pkt);
                        out_addrs.push(addr);
                    }
                    PacketOutcome::SendUnchanged => {
                        out_buf.extend_from_slice(pkt);
                        out_addrs.push(addr);
                    }
                    PacketOutcome::SendRst(mut rst) => {
                        addr.set_outbound(false);
                        addr.set_checksum_flags(false, false, false);
                        shared.wd_lib.calc_checksums(&mut rst, &mut addr);
                        out_buf.extend_from_slice(&rst);
                        out_addrs.push(addr);
                    }
                    PacketOutcome::DropOrParked => {}
                }
            }

            if !out_addrs.is_empty() {
                if let Err(code) = shared.net_handle.send_batch(&out_buf, &out_addrs) {
                    if !shared.stop_flag.load(Ordering::Acquire) {
                        debug!(win32_error = code, "slow-path send_batch failed");
                    }
                }
            }
        }

        watchdog.mark_idle(worker_idx);
        debug!(worker = worker_idx, "NETWORK worker thread exited");
    }

    enum PacketOutcome {
        SendUnchanged,
        SendModified,
        SendRst([u8; 40]),
        DropOrParked,
    }

    /// Cheap read-only check: does this outbound IPv4 TCP packet belong to the relay, an active
    /// redirected flow, or a new SYN to a non-bypass destination?
    #[inline]
    fn packet_needs_handling(shared: &Shared, pkt: &[u8]) -> bool {
        let Some(meta) = parse_ipv4_tcp(pkt) else {
            return false;
        };
        if meta.src_port == shared.relay_port {
            return true;
        }
        let c_key = ClientFlowKey {
            client_ip: meta.src_ip,
            client_port: meta.src_port,
            dst_ip: meta.dst_ip,
            dst_port: meta.dst_port,
        };
        if shared.flows.by_client(&c_key).is_some() {
            return true;
        }
        meta.is_syn_only() && !is_bypass_ipv4(meta.dst_ip)
    }

    fn process_outbound_packet(
        shared: &Shared,
        pkt: &mut [u8],
        addr: &mut WinDivertAddress,
    ) -> PacketOutcome {
        let Some(meta) = parse_ipv4_tcp(pkt) else {
            return PacketOutcome::SendUnchanged;
        };
        let now_ms = shared.flows.now_ms();

        // (a) Packet produced by our local relay returning toward the app:
        //     C_ip:R_port -> D_ip:C_port  ==>  D_ip:D_port -> C_ip:C_port (inbound)
        if meta.src_port == shared.relay_port {
            let r_key = RelayPeerKey {
                local_ip: meta.src_ip,
                peer_ip: meta.dst_ip,
                peer_port: meta.dst_port,
            };
            if let Some(flow) = shared.flows.by_relay_peer(&r_key) {
                if rewrite_relay_to_client(pkt, meta.ihl_bytes, flow.dst_port).is_some() {
                    addr.set_outbound(false);
                    if meta.is_rst() {
                        flow.mark_rst(now_ms);
                    } else if meta.is_fin() {
                        flow.mark_fin(false, now_ms);
                    } else {
                        flow.touch(now_ms);
                    }
                    return PacketOutcome::SendModified;
                }
            }
            return PacketOutcome::SendUnchanged;
        }

        // (b) Packet produced by an already-redirected app flow:
        //     C_ip:C_port -> D_ip:D_port  ==>  D_ip:C_port -> C_ip:R_port (inbound)
        let c_key = ClientFlowKey {
            client_ip: meta.src_ip,
            client_port: meta.src_port,
            dst_ip: meta.dst_ip,
            dst_port: meta.dst_port,
        };
        if let Some(flow) = shared.flows.by_client(&c_key) {
            if rewrite_client_to_relay(pkt, meta.ihl_bytes, shared.relay_port).is_some() {
                addr.set_outbound(false);
                if meta.is_rst() {
                    flow.mark_rst(now_ms);
                } else if meta.is_fin() {
                    flow.mark_fin(true, now_ms);
                } else {
                    flow.touch(now_ms);
                }
                return PacketOutcome::SendModified;
            }
            return PacketOutcome::SendUnchanged;
        }

        // (c) New outbound connection attempt (SYN without ACK)
        if meta.is_syn_only() {
            if is_bypass_ipv4(meta.dst_ip) {
                return PacketOutcome::SendUnchanged;
            }
            let pid_key = SocketPidKey {
                local_port: meta.src_port,
                remote_ip: meta.dst_ip,
                remote_port: meta.dst_port,
                proto: IPPROTO_TCP,
            };
            if let Some(entry) = shared.pid_map.get(&pid_key) {
                let pid = entry.value().0;
                return apply_syn_decision(shared, pkt, addr, meta, pid);
            }

            // PID not yet observed from SOCKET handle: park non-blockingly!
            shared.stats.pending_parked.fetch_add(1, Ordering::Relaxed);
            match shared.pending_syns.park(pid_key, pkt.to_vec(), *addr) {
                Ok(()) => return PacketOutcome::DropOrParked,
                Err(_) => {
                    // Queue full: pass Direct (never drop).
                    shared
                        .stats
                        .pending_unknown_direct
                        .fetch_add(1, Ordering::Relaxed);
                    return PacketOutcome::SendUnchanged;
                }
            }
        }

        // (d) Everything else passes unchanged.
        PacketOutcome::SendUnchanged
    }

    fn apply_syn_decision(
        shared: &Shared,
        pkt: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: crate::packet::Ipv4TcpMeta,
        pid: u32,
    ) -> PacketOutcome {
        let (action, exe) = shared.matcher.decide(pid);
        match action {
            Action::Direct => PacketOutcome::SendUnchanged,
            Action::Block => {
                shared.stats.flows_blocked.fetch_add(1, Ordering::Relaxed);
                info!(
                    pid,
                    exe = %exe,
                    dst = %format!("{}:{}", meta.dst_ip, meta.dst_port),
                    "BLOCKED (injecting TCP RST)"
                );
                match build_rst_from_syn(pkt) {
                    Some(rst) => PacketOutcome::SendRst(rst),
                    None => PacketOutcome::DropOrParked,
                }
            }
            Action::Redirect => {
                shared
                    .stats
                    .flows_redirected
                    .fetch_add(1, Ordering::Relaxed);
                shared.flows.insert(
                    meta.src_ip,
                    meta.src_port,
                    meta.dst_ip,
                    meta.dst_port,
                    pid,
                    exe,
                );
                if rewrite_client_to_relay(pkt, meta.ihl_bytes, shared.relay_port).is_some() {
                    addr.set_outbound(false);
                    PacketOutcome::SendModified
                } else {
                    PacketOutcome::SendUnchanged
                }
            }
        }
    }

    fn dispatch_syn_with_pid(
        shared: &Shared,
        pkt: &mut [u8],
        addr: &mut WinDivertAddress,
        pid: u32,
    ) {
        let Some(meta) = parse_ipv4_tcp(pkt) else {
            let _ = shared.net_handle.send_one(pkt, addr);
            return;
        };
        match apply_syn_decision(shared, pkt, addr, meta, pid) {
            PacketOutcome::SendUnchanged => {
                let _ = shared.net_handle.send_one(pkt, addr);
            }
            PacketOutcome::SendModified => {
                shared.wd_lib.calc_checksums(pkt, addr);
                let _ = shared.net_handle.send_one(pkt, addr);
            }
            PacketOutcome::SendRst(mut rst) => {
                addr.set_outbound(false);
                addr.set_checksum_flags(false, false, false);
                shared.wd_lib.calc_checksums(&mut rst, addr);
                let _ = shared.net_handle.send_one(&rst, addr);
            }
            PacketOutcome::DropOrParked => {}
        }
    }

    fn print_summary(shared: &Shared, watchdog_tripped: bool) {
        info!(
            packets_total = shared.stats.packets_total.load(Ordering::Relaxed),
            fast_path_batches = shared.stats.fast_path_batches.load(Ordering::Relaxed),
            socket_connect_events = shared.stats.socket_connect_events.load(Ordering::Relaxed),
            flows_redirected = shared.stats.flows_redirected.load(Ordering::Relaxed),
            flows_blocked = shared.stats.flows_blocked.load(Ordering::Relaxed),
            pending_parked = shared.stats.pending_parked.load(Ordering::Relaxed),
            pending_resolved_by_event = shared
                .stats
                .pending_resolved_by_event
                .load(Ordering::Relaxed),
            pending_resolved_by_table = shared
                .stats
                .pending_resolved_by_table
                .load(Ordering::Relaxed),
            pending_unknown_direct = shared.stats.pending_unknown_direct.load(Ordering::Relaxed),
            relay_accepted = shared.relay_stats.accepted.load(Ordering::Relaxed),
            relay_unauthorized_rejected = shared
                .relay_stats
                .unauthorized_rejected
                .load(Ordering::Relaxed),
            relay_completed = shared.relay_stats.completed.load(Ordering::Relaxed),
            relay_upstream_failed = shared.relay_stats.upstream_failed.load(Ordering::Relaxed),
            relay_bytes_up = shared.relay_stats.bytes_up.load(Ordering::Relaxed),
            relay_bytes_down = shared.relay_stats.bytes_down.load(Ordering::Relaxed),
            watchdog_tripped,
            "M0 spike summary"
        );
    }
}
