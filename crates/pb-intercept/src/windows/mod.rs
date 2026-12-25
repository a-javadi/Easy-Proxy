//! Production Windows WinDivert interceptor (Milestone M2).
//!
//! Features:
//! - Dual-stack IPv4 + IPv6 TCP streamdump-style reflection
//! - Dynamic IPv6 policy (`Redirect` | `Block` with IPv6 RST | `Direct`)
//! - Per-app QUIC (UDP port 443) blocking for proxied/blocked apps
//! - Non-blocking bounded `PendingSynQueue` with `GetExtendedTcpTable` fallback
//! - Zero-copy fast path for untouched direct traffic batches
//! - Dedicated OS-thread watchdog (Section 8.9) + firewall-suspect detector (Section 8.10)

pub mod forward;
pub mod watchdog;
pub mod windivert_ffi;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use chrono::Utc;
use dashmap::DashMap;
use pb_core::flow::FlowInsert;
use pb_core::{
    ClientFlowKey, Config, ConnEvent, ConnState, Decider, Decision, EngineStatus, Event, EventSink,
    FlowTable, FlowTarget, InterceptCtx, InterceptHandle, Interceptor, Ipv6Policy,
    NetworkAdapterInfo, NewConn, ProcessTracker, RelayPeerKey, Target,
};
use pb_procinfo::{lookup_tcp_pid, ProcessMonitor};
use tracing::{debug, info, warn};

use crate::forward_policy::{rewrite_forward_relay_to_client, ForwardFlowTable};
use crate::packet::{
    build_rst_from_syn, build_udp_response_packet, extract_udp_payload, packet_wire_len,
    parse_ip_tcp, parse_ip_udp, rewrite_client_to_relay, rewrite_relay_to_client, IpTcpMeta,
    IPPROTO_TCP, IPPROTO_UDP,
};
use crate::pending::{PendingSynQueue, SocketPidKey};
use watchdog::{WatchdogHandle, WatchdogState};
use windivert_ffi::{
    socket_addr_to_ip, WinDivertAddress, WinDivertHandle, WinDivertLib, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_FLAG_RECV_ONLY,
    WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_NETWORK, WINDIVERT_LAYER_SOCKET, WINDIVERT_MTU_MAX,
    WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
};

const BATCH_MAX: usize = 16;
const SOCKET_BATCH_MAX: usize = 64;
const PENDING_SYN_CAP: usize = 512;
const PENDING_SYN_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
pub struct WinDivertConfig {
    pub worker_threads: usize,
    /// Optional debug stall trigger for Scenario S8 watchdog verification.
    pub simulate_stall_after_secs: Option<u64>,
}

impl Default for WinDivertConfig {
    fn default() -> Self {
        Self {
            worker_threads: 2,
            simulate_stall_after_secs: None,
        }
    }
}

/// Callback invoked asynchronously on outbound `UDP/53` DNS queries matching a configured
/// `app.dns_server_id` or `settings.default_dns_id`. Call `reply(wire_response)` to inject the
/// synthesized response packet back inbound to the originating app on the exact original interface.
pub type DnsPacketHandler =
    Arc<dyn Fn(uuid::Uuid, Vec<u8>, Box<dyn FnOnce(Vec<u8>) + Send>) + Send + Sync>;

pub struct WinDivertInterceptor {
    wd_cfg: WinDivertConfig,
    live_config: Arc<ArcSwap<Config>>,
    tracker: Arc<ProcessTracker>,
    monitor: Option<Arc<ProcessMonitor>>,
    dns_handler: Option<DnsPacketHandler>,
}

impl WinDivertInterceptor {
    pub fn new(
        wd_cfg: WinDivertConfig,
        live_config: Arc<ArcSwap<Config>>,
        tracker: Arc<ProcessTracker>,
        monitor: Option<Arc<ProcessMonitor>>,
    ) -> Self {
        Self {
            wd_cfg,
            live_config,
            tracker,
            monitor,
            dns_handler: None,
        }
    }

    /// Attaches a non-blocking DNS packet forwarder callback for direct `UDP/53` interception.
    pub fn with_dns_handler(mut self, handler: DnsPacketHandler) -> Self {
        self.dns_handler = Some(handler);
        self
    }
}

/// Base offset for synthetic blocked-connection event IDs: stays above `FlowTable`
/// IDs (which start at 1) while remaining safely within JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
const BLOCKED_EVENT_ID_BASE: u64 = 1u64 << 48;

static NEXT_BLOCKED_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_blocked_event_id() -> u64 {
    let seq = NEXT_BLOCKED_SEQ.fetch_add(1, Ordering::Relaxed);
    BLOCKED_EVENT_ID_BASE + seq
}

pub(super) struct Shared {
    pub(super) wd_lib: Arc<WinDivertLib>,
    pub(super) net_handle: Arc<WinDivertHandle>,
    sock_handle: Arc<WinDivertHandle>,
    pub(super) relay_port_v4: u16,
    relay_port_v6: Option<u16>,
    decider: Arc<dyn Decider>,
    pub(super) flows: Arc<FlowTable>,
    pub(super) events: EventSink,
    pub(super) live_config: Arc<ArcSwap<Config>>,
    tracker: Arc<ProcessTracker>,
    monitor: Option<Arc<ProcessMonitor>>,
    pid_map: DashMap<SocketPidKey, (u32, Instant)>,
    adapter_cache: Mutex<Option<(Instant, Vec<NetworkAdapterInfo>)>>,
    pub(super) dns_handler: Option<DnsPacketHandler>,
    pub(super) forward_table: ForwardFlowTable,
    /// Stores the original client `(IfIdx, SubIfIdx)` per `flow.id` so reflected `Relay -> App`
    /// packets are always injected inbound on the exact interface owning `C_ip` (fixes Windows
    /// Strong Host Model drops on multi-homed machines or when a TUN VPN has an equal-metric route).
    flow_ifidx: DashMap<u64, (u32, u32)>,
    pending_syns: PendingSynQueue<WinDivertAddress>,
    pub(super) stop_flag: AtomicBool,
    flows_redirected: AtomicU64,
    flows_established_seen: AtomicU64,
    pub(super) quic_dropped: AtomicU64,
}

struct WinDivertActiveHandle {
    shared: Arc<Shared>,
    wd_state: Arc<WatchdogState>,
    watchdog: Option<WatchdogHandle>,
    forward_handle: Option<Arc<WinDivertHandle>>,
    forward_thread: Option<JoinHandle<()>>,
    sock_thread: Option<JoinHandle<()>>,
    pending_thread: Option<JoinHandle<()>>,
    net_threads: Vec<JoinHandle<()>>,
}

impl WinDivertActiveHandle {
    fn shutdown_inner(&mut self) {
        self.shared.stop_flag.store(true, Ordering::Release);
        if let Some(ref fwd) = self.forward_handle {
            fwd.shutdown();
        }
        self.shared.net_handle.shutdown();
        self.shared.sock_handle.shutdown();

        if let Some(wd) = self.watchdog.take() {
            wd.stop();
        }
        if let Some(t) = self.forward_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.sock_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.pending_thread.take() {
            let _ = t.join();
        }
        if !self.wd_state.is_tripped() {
            for t in self.net_threads.drain(..) {
                let _ = t.join();
            }
        } else {
            self.net_threads.clear();
        }

        if let Some(fwd) = self.forward_handle.take() {
            fwd.close();
        }
        self.shared.forward_table.clear();
        self.shared.net_handle.close();
        self.shared.sock_handle.close();
    }
}

impl InterceptHandle for WinDivertActiveHandle {
    fn stop(mut self: Box<Self>) {
        self.shutdown_inner();
    }
}

impl Drop for WinDivertActiveHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

impl Interceptor for WinDivertInterceptor {
    fn start(&self, ctx: InterceptCtx) -> Result<Box<dyn InterceptHandle>> {
        let wd_lib = WinDivertLib::load_default().context(
            "could not load WinDivert.dll; ensure WinDivert.dll and WinDivert64.sys are next to the executable",
        )?;

        // Open SOCKET layer first so CONNECT events are observed before NETWORK diverts SYNs.
        let (sock_filter, net_filter) = if self.dns_handler.is_some() {
            (
                "event == CONNECT and !loopback and (tcp or (udp and (remotePort == 443 or remotePort == 53)))",
                "outbound and !loopback and (tcp or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))",
            )
        } else {
            (
                "event == CONNECT and !loopback and (tcp or (udp and remotePort == 443))",
                "outbound and !loopback and (tcp or (udp and udp.DstPort == 443))",
            )
        };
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

        let net_handle = Arc::new(
            wd_lib
                .open(net_filter, WINDIVERT_LAYER_NETWORK, 0, 0)
                .context("failed to open WinDivert NETWORK handle")?,
        );

        // Bounded driver queues (Section 8.9)
        for (name, h) in [("SOCKET", &sock_handle), ("NETWORK", &net_handle)] {
            let _ = h
                .set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 4096)
                .map_err(|e| warn!(handle = name, error = %e, "set QUEUE_LENGTH failed"));
            let _ = h
                .set_param(WINDIVERT_PARAM_QUEUE_TIME, 1000)
                .map_err(|e| warn!(handle = name, error = %e, "set QUEUE_TIME failed"));
            let _ = h
                .set_param(WINDIVERT_PARAM_QUEUE_SIZE, 4 * 1024 * 1024)
                .map_err(|e| warn!(handle = name, error = %e, "set QUEUE_SIZE failed"));
        }

        info!(
            relay_port_v4 = ctx.relay_port_v4,
            relay_port_v6 = ?ctx.relay_port_v6,
            workers = self.wd_cfg.worker_threads,
            "WinDivert dual-stack interceptor started"
        );

        let shared = Arc::new(Shared {
            wd_lib,
            net_handle: Arc::clone(&net_handle),
            sock_handle: Arc::clone(&sock_handle),
            relay_port_v4: ctx.relay_port_v4,
            relay_port_v6: ctx.relay_port_v6,
            decider: ctx.decider,
            flows: ctx.flows,
            events: ctx.events,
            live_config: Arc::clone(&self.live_config),
            tracker: Arc::clone(&self.tracker),
            monitor: self.monitor.clone(),
            pid_map: DashMap::new(),
            adapter_cache: Mutex::new(None),
            dns_handler: self.dns_handler.clone(),
            forward_table: ForwardFlowTable::default(),
            flow_ifidx: DashMap::new(),
            pending_syns: PendingSynQueue::new(PENDING_SYN_CAP, PENDING_SYN_TIMEOUT),
            stop_flag: AtomicBool::new(false),
            flows_redirected: AtomicU64::new(0),
            flows_established_seen: AtomicU64::new(0),
            quic_dropped: AtomicU64::new(0),
        });

        let num_workers = self.wd_cfg.worker_threads.max(1);
        let wd_state = Arc::new(WatchdogState::new(num_workers));

        // Watchdog OS thread (Section 8.9)
        let shared_wd = Arc::clone(&shared);
        let watchdog = WatchdogHandle::spawn(
            Arc::clone(&wd_state),
            Duration::from_millis(250),
            Duration::from_secs(2),
            move |worker, elapsed_ms| {
                shared_wd.stop_flag.store(true, Ordering::Release);
                shared_wd.net_handle.shutdown();
                shared_wd.sock_handle.shutdown();
                shared_wd.net_handle.close();
                shared_wd.sock_handle.close();
                shared_wd.events.emit(Event::Warning(format!(
                    "Watchdog fired: packet worker {worker} stalled for {elapsed_ms}ms; WinDivert handles released to restore direct networking."
                )));
                shared_wd
                    .events
                    .emit(Event::EngineState(EngineStatus::Error(
                        "watchdog: packet loop stalled".into(),
                    )));
            },
        )?;

        let shared_sock = Arc::clone(&shared);
        let sock_thread = thread::Builder::new()
            .name("pb-wd-socket".into())
            .spawn(move || socket_loop(shared_sock))?;

        let shared_pending = Arc::clone(&shared);
        let pending_thread = thread::Builder::new()
            .name("pb-wd-pending".into())
            .spawn(move || pending_and_maintenance_loop(shared_pending))?;

        let mut net_threads = Vec::with_capacity(num_workers);
        for idx in 0..num_workers {
            let shared_w = Arc::clone(&shared);
            let wd_w = Arc::clone(&wd_state);
            let stall_after = if idx == 0 {
                self.wd_cfg
                    .simulate_stall_after_secs
                    .map(Duration::from_secs)
            } else {
                None
            };
            let t = thread::Builder::new()
                .name(format!("pb-wd-net-{idx}"))
                .spawn(move || network_worker_loop(idx, shared_w, wd_w, stall_after))?;
            net_threads.push(t);
        }

        let (forward_handle, forward_thread) =
            match forward::maybe_start_forward_worker(Arc::clone(&shared)) {
                Some((h, t)) => (Some(h), Some(t)),
                None => (None, None),
            };

        Ok(Box::new(WinDivertActiveHandle {
            shared,
            wd_state,
            watchdog: Some(watchdog),
            forward_handle,
            forward_thread,
            sock_thread: Some(sock_thread),
            pending_thread: Some(pending_thread),
            net_threads,
        }))
    }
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
                    if sock.protocol != IPPROTO_TCP && sock.protocol != IPPROTO_UDP {
                        continue;
                    }
                    let remote_ip = socket_addr_to_ip(sock.remote_addr);
                    let key = SocketPidKey {
                        local_port: sock.local_port,
                        remote_ip,
                        remote_port: sock.remote_port,
                        proto: sock.protocol,
                    };
                    // Resolve brand-new PIDs BEFORE publishing to `pid_map`, so the NETWORK worker
                    // never calls `decider.decide()` while `tracker` is still missing this PID!
                    if sock.process_id != 0 && !shared.tracker.is_known(sock.process_id) {
                        if let Some(mon) = &shared.monitor {
                            mon.resolve_pid_now(sock.process_id);
                        }
                    }

                    shared.pid_map.insert(key, (sock.process_id, now));

                    if sock.protocol == IPPROTO_TCP {
                        let parked = shared.pending_syns.take_for_key(&key);
                        for mut item in parked {
                            dispatch_syn_with_pid(
                                &shared,
                                &mut item.packet,
                                &mut item.addr,
                                sock.process_id,
                            );
                        }
                    }
                }
            }
            Err(code) if code == ERROR_NO_DATA || code == ERROR_OPERATION_ABORTED => break,
            Err(code) => {
                if shared.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                warn!(win32_error = code, "WinDivert SOCKET recv error");
            }
        }
    }
    debug!("WinDivert SOCKET event loop exited");
}

fn pending_and_maintenance_loop(shared: Arc<Shared>) {
    let mut last_prune = Instant::now();
    let mut first_redirect_at: Option<Instant> = None;
    let mut warned_firewall = false;

    while !shared.stop_flag.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(10));
        let now = Instant::now();

        let expired = shared.pending_syns.drain_expired(now);
        for mut item in expired {
            let pid = shared
                .pid_map
                .get(&item.key)
                .map(|e| e.value().0)
                .or_else(|| {
                    lookup_tcp_pid(
                        item.key.local_port,
                        SocketAddr::new(item.key.remote_ip, item.key.remote_port),
                    )
                });

            if let Some(pid) = pid {
                if !shared.tracker.is_known(pid) {
                    if let Some(mon) = &shared.monitor {
                        mon.resolve_pid_now(pid);
                    }
                }
                dispatch_syn_with_pid(&shared, &mut item.packet, &mut item.addr, pid);
            } else {
                debug!(key = ?item.key, "SYN PID unknown after deadline; passing Direct");
                let _ = shared.net_handle.send_one(&item.packet, &item.addr);
            }
        }

        if now.duration_since(last_prune) >= Duration::from_secs(2) {
            last_prune = now;
            shared
                .pid_map
                .retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(30));
            if shared.flow_ifidx.len() > shared.flows.len().saturating_add(256) {
                shared.flow_ifidx.clear();
            }

            // Firewall-suspect check (Section 8.10)
            let redirected = shared.flows_redirected.load(Ordering::Relaxed);
            let established = shared.flows_established_seen.load(Ordering::Relaxed);
            if redirected > 0 && established == 0 {
                let started = *first_redirect_at.get_or_insert(now);
                if !warned_firewall && now.duration_since(started) >= Duration::from_secs(3) {
                    warned_firewall = true;
                    shared.events.emit(Event::Warning(
                        "FIREWALL SUSPECTED: outbound connections were redirected, but the local relay received 0 responses after 3s. Windows Defender Firewall may be blocking inbound reflected packets to Easy-Proxy.".into(),
                    ));
                }
            }
        }
    }
}

fn network_worker_loop(
    worker_idx: usize,
    shared: Arc<Shared>,
    watchdog: Arc<WatchdogState>,
    stall_after: Option<Duration>,
) {
    let start = Instant::now();
    let mut stalled_once = false;

    let mut pkt_buf = vec![0u8; BATCH_MAX * WINDIVERT_MTU_MAX];
    let mut addrs = [WinDivertAddress::default(); BATCH_MAX];
    // Pre-size to the maximum possible batch footprint so the hot path never reallocates `out_buf`.
    let mut out_buf = Vec::with_capacity(BATCH_MAX * WINDIVERT_MTU_MAX);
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

        let mut all_untouched = true;
        let mut offset = 0usize;
        let mut slices: [(usize, usize, bool); BATCH_MAX] = [(0, 0, false); BATCH_MAX];
        let mut valid_count = 0usize;

        for slot in slices.iter_mut().take(count) {
            if offset >= recv_len {
                break;
            }
            let pkt_len = if count == 1 {
                recv_len
            } else {
                match packet_wire_len(&pkt_buf[offset..recv_len]) {
                    Some(l) => l,
                    None => {
                        all_untouched = false;
                        break;
                    }
                }
            };
            let needs = packet_needs_handling(&shared, &pkt_buf[offset..offset + pkt_len]);
            *slot = (offset, pkt_len, needs);
            valid_count += 1;
            if needs {
                all_untouched = false;
            }
            offset += pkt_len;
        }

        if all_untouched && valid_count == count {
            if let Err(code) = shared
                .net_handle
                .send_batch(&pkt_buf[..recv_len], &addrs[..count])
            {
                if !shared.stop_flag.load(Ordering::Acquire) {
                    warn!(win32_error = code, "fast-path send_batch failed");
                }
            }
            continue;
        }

        out_buf.clear();
        out_addrs.clear();
        for (i, &(start_off, len, needs)) in slices.iter().take(valid_count).enumerate() {
            let pkt = &mut pkt_buf[start_off..start_off + len];
            let mut addr = addrs[i];
            if !needs {
                out_buf.extend_from_slice(pkt);
                out_addrs.push(addr);
                continue;
            }
            match process_outbound_packet(&shared, pkt, &mut addr) {
                PacketOutcome::SendUnchanged => {
                    out_buf.extend_from_slice(pkt);
                    out_addrs.push(addr);
                }
                PacketOutcome::SendModified => {
                    shared.wd_lib.calc_checksums(pkt, &mut addr);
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
                    warn!(
                        win32_error = code,
                        count = out_addrs.len(),
                        "slow-path send_batch failed"
                    );
                }
            }
        }
    }

    watchdog.mark_idle(worker_idx);
}

enum PacketOutcome {
    SendUnchanged,
    SendModified,
    SendRst(Vec<u8>),
    DropOrParked,
}

#[inline]
fn packet_needs_handling(shared: &Shared, pkt: &[u8]) -> bool {
    if let Some(meta) = parse_ip_tcp(pkt) {
        let is_relay = if meta.is_ipv6 {
            shared.relay_port_v6 == Some(meta.src_port)
        } else {
            meta.src_port == shared.relay_port_v4
        };
        if is_relay {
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
        return meta.is_syn_only();
    }
    if let Some(udp) = parse_ip_udp(pkt) {
        if udp.dst_port == 443 && shared.live_config.load().settings.block_quic_for_proxied {
            return true;
        }
        if udp.dst_port == 53 && shared.dns_handler.is_some() {
            let cfg = shared.live_config.load();
            return cfg.settings.default_dns_id.is_some()
                || cfg.apps.iter().any(|a| a.dns_server_id.is_some());
        }
    }
    false
}

fn process_outbound_packet(
    shared: &Shared,
    pkt: &mut [u8],
    addr: &mut WinDivertAddress,
) -> PacketOutcome {
    // 1. Handle TCP (IPv4 & IPv6) first since TCP dominates filtered traffic.
    let Some(meta) = parse_ip_tcp(pkt) else {
        // 2. Handle UDP/443 (QUIC blocking) and UDP/53 (direct DNS interception)
        if let Some(udp) = parse_ip_udp(pkt) {
            if udp.dst_port == 53 {
                if let Some(ref dns_handler) = shared.dns_handler {
                    let key = SocketPidKey {
                        local_port: udp.src_port,
                        remote_ip: udp.dst_ip,
                        remote_port: 53,
                        proto: IPPROTO_UDP,
                    };
                    let pid = shared.pid_map.get(&key).map(|e| e.value().0);
                    // Never intercept Easy-Proxy's own outbound DNS lookups (prevents loops).
                    if pid != Some(std::process::id()) {
                        let cfg = shared.live_config.load();
                        let app_dns_id = pid
                            .and_then(|p| shared.tracker.lookup_match(p))
                            .and_then(|(app_id, _)| app_id)
                            .and_then(|id| cfg.apps.iter().find(|a| a.id == id))
                            .and_then(|a| a.dns_server_id);
                        if let Some(dns_id) = app_dns_id.or(cfg.settings.default_dns_id) {
                            if let Some((query_meta, payload)) = extract_udp_payload(pkt) {
                                let query_bytes = payload.to_vec();
                                let mut reply_addr = *addr;
                                let wd_lib = Arc::clone(&shared.wd_lib);
                                let net_handle = Arc::clone(&shared.net_handle);
                                let stop_flag = &shared.stop_flag;
                                let _ = stop_flag;
                                let reply_fn: Box<dyn FnOnce(Vec<u8>) + Send> =
                                    Box::new(move |resp_payload: Vec<u8>| {
                                        if let Some(mut resp_pkt) =
                                            build_udp_response_packet(&query_meta, &resp_payload)
                                        {
                                            reply_addr.set_outbound(false);
                                            reply_addr.set_checksum_flags(false, false, false);
                                            wd_lib.calc_checksums(&mut resp_pkt, &mut reply_addr);
                                            let _ = net_handle.send_one(&resp_pkt, &reply_addr);
                                        }
                                    });
                                dns_handler(dns_id, query_bytes, reply_fn);
                                return PacketOutcome::DropOrParked;
                            }
                        }
                    }
                }
            }
            if udp.dst_port == 443 && shared.live_config.load().settings.block_quic_for_proxied {
                let key = SocketPidKey {
                    local_port: udp.src_port,
                    remote_ip: udp.dst_ip,
                    remote_port: 443,
                    proto: IPPROTO_UDP,
                };
                if let Some(entry) = shared.pid_map.get(&key) {
                    let pid = entry.value().0;
                    let decision = shared.decider.decide(&NewConn {
                        pid,
                        src: SocketAddr::new(udp.src_ip, udp.src_port),
                        dst: SocketAddr::new(udp.dst_ip, udp.dst_port),
                    });
                    if !matches!(decision, Decision::Direct) {
                        shared.quic_dropped.fetch_add(1, Ordering::Relaxed);
                        return PacketOutcome::DropOrParked;
                    }
                }
            }
        }
        return PacketOutcome::SendUnchanged;
    };
    let now_ms = shared.flows.now_ms();

    // (a) Outbound packet from local relay back toward app
    let relay_port_matches = if meta.is_ipv6 {
        shared.relay_port_v6 == Some(meta.src_port)
    } else {
        meta.src_port == shared.relay_port_v4
    };
    if relay_port_matches {
        if !meta.is_ipv6 {
            if let Some(fwd_entry) = shared
                .forward_table
                .lookup_relay(meta.dst_ip, meta.dst_port)
            {
                if rewrite_forward_relay_to_client(
                    pkt,
                    &meta,
                    fwd_entry.orig_dst_ip,
                    fwd_entry.orig_dst_port,
                )
                .is_some()
                {
                    addr.set_network(fwd_entry.if_idx, fwd_entry.sub_if_idx);
                    addr.set_outbound(true);
                    shared
                        .flows_established_seen
                        .fetch_add(1, Ordering::Relaxed);
                    return PacketOutcome::SendModified;
                }
            }
        }
        let r_key = RelayPeerKey {
            local_ip: meta.src_ip,
            peer_ip: meta.dst_ip,
            peer_port: meta.dst_port,
        };
        if let Some(flow) = shared.flows.by_relay_peer(&r_key) {
            let orig_if = shared.flow_ifidx.get(&flow.id).map(|e| *e.value());
            if (meta.flags & crate::packet::TCP_FLAG_SYN) != 0 {
                let cur_net = addr.network();
                debug!(
                    flow_id = flow.id,
                    relay_if_idx = cur_net.if_idx,
                    client_if_idx = ?orig_if,
                    "RELAY SYN-ACK reflected to app"
                );
            }
            if rewrite_relay_to_client(pkt, &meta, flow.dst_port).is_some() {
                if let Some((if_idx, sub_if_idx)) = orig_if {
                    addr.set_network(if_idx, sub_if_idx);
                }
                addr.set_outbound(false);
                shared
                    .flows_established_seen
                    .fetch_add(1, Ordering::Relaxed);
                if meta.is_rst() {
                    flow.mark_rst(now_ms);
                } else if meta.is_fin() {
                    flow.mark_fin(false, now_ms);
                } else {
                    flow.touch(now_ms);
                }
                return PacketOutcome::SendModified;
            }
        } else {
            warn!(
                src = %SocketAddr::new(meta.src_ip, meta.src_port),
                dst = %SocketAddr::new(meta.dst_ip, meta.dst_port),
                flags = meta.flags,
                "RELAY packet missed FlowTable by_relay_peer"
            );
        }
        return PacketOutcome::SendUnchanged;
    }

    // (b) Outbound packet for an already-redirected app flow
    let c_key = ClientFlowKey {
        client_ip: meta.src_ip,
        client_port: meta.src_port,
        dst_ip: meta.dst_ip,
        dst_port: meta.dst_port,
    };
    if let Some(flow) = shared.flows.by_client(&c_key) {
        let target_relay_port = if meta.is_ipv6 {
            match shared.relay_port_v6 {
                Some(p) => p,
                None => return PacketOutcome::SendUnchanged,
            }
        } else {
            shared.relay_port_v4
        };
        if rewrite_client_to_relay(pkt, &meta, target_relay_port).is_some() {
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
        let pid_key = SocketPidKey {
            local_port: meta.src_port,
            remote_ip: meta.dst_ip,
            remote_port: meta.dst_port,
            proto: IPPROTO_TCP,
        };
        if let Some(entry) = shared.pid_map.get(&pid_key) {
            let pid = entry.value().0;
            // Only decide on the hot path if ProcessTracker already knows this PID (tracked or inaccessible).
            if pid == 0 || pid == std::process::id() || shared.tracker.is_known(pid) {
                return apply_syn_decision(shared, pkt, addr, meta, pid);
            }
        }
        // Park non-blockingly waiting up to 50ms for SOCKET event / TCP table fallback.
        return match shared.pending_syns.park(pid_key, pkt.to_vec(), *addr) {
            Ok(()) => PacketOutcome::DropOrParked,
            Err(_) => PacketOutcome::SendUnchanged,
        };
    }

    PacketOutcome::SendUnchanged
}

fn apply_syn_decision(
    shared: &Shared,
    pkt: &mut [u8],
    addr: &mut WinDivertAddress,
    meta: IpTcpMeta,
    pid: u32,
) -> PacketOutcome {
    let conn = NewConn {
        pid,
        src: SocketAddr::new(meta.src_ip, meta.src_port),
        dst: SocketAddr::new(meta.dst_ip, meta.dst_port),
    };
    let decision = shared.decider.decide(&conn);

    let (flow_target, app_id) = match decision {
        Decision::Direct => return PacketOutcome::SendUnchanged,
        Decision::Block => {
            let proc_info = shared.tracker.lookup(pid);
            let app_id = proc_info.as_ref().and_then(|p| p.matched_app);
            let exe = proc_info
                .map(|p| p.exe_path)
                .unwrap_or_else(|| format!("pid:{pid}"));
            shared.events.emit(Event::Connection(ConnEvent {
                id: next_blocked_event_id(),
                ts: Utc::now(),
                pid,
                app_id,
                exe,
                dst: conn.dst,
                domain: None,
                target: Target::Block,
                state: ConnState::Blocked,
                bytes_up: 0,
                bytes_down: 0,
                error: None,
            }));
            return match build_rst_from_syn(pkt) {
                Some(rst) => PacketOutcome::SendRst(rst),
                None => PacketOutcome::DropOrParked,
            };
        }
        Decision::Proxy { proxy_id, app_id } => (FlowTarget::Proxy(proxy_id), app_id),
        Decision::Adapter { adapter_id, app_id } => (FlowTarget::Adapter(adapter_id), app_id),
    };

    let relay_port = if meta.is_ipv6 {
        let policy = shared.live_config.load().settings.ipv6_policy_for_proxied;
        match policy {
            Ipv6Policy::Direct => return PacketOutcome::SendUnchanged,
            Ipv6Policy::Block => {
                return match build_rst_from_syn(pkt) {
                    Some(rst) => PacketOutcome::SendRst(rst),
                    None => PacketOutcome::DropOrParked,
                };
            }
            Ipv6Policy::Redirect => {
                // Before accepting an IPv6 TCP SYN locally for a bound adapter, verify that the
                // adapter actually has a routable IPv6 address for this destination scope.
                // Rejecting unreachable IPv6 SYNs with an immediate RST preserves Happy Eyeballs
                // fallback to IPv4 (e.g. on link-local-only Wi-Fi or VirtualBox NAT ULA `fd17::`).
                if let FlowTarget::Adapter(ref adapter_id) = flow_target {
                    if let IpAddr::V6(dst_v6) = meta.dst_ip {
                        if !adapter_can_route_ipv6(shared, adapter_id, dst_v6) {
                            debug!(
                                pid,
                                adapter_id = %adapter_id,
                                dst = %conn.dst,
                                "rejecting IPv6 SYN with RST: bound adapter has no routable IPv6 for destination"
                            );
                            return match build_rst_from_syn(pkt) {
                                Some(rst) => PacketOutcome::SendRst(rst),
                                None => PacketOutcome::DropOrParked,
                            };
                        }
                    }
                }
                match shared.relay_port_v6 {
                    Some(p6) => p6,
                    None => {
                        // Fail-closed: reject IPv6 with RST so app falls back to IPv4
                        return match build_rst_from_syn(pkt) {
                            Some(rst) => PacketOutcome::SendRst(rst),
                            None => PacketOutcome::DropOrParked,
                        };
                    }
                }
            }
        }
    } else {
        shared.relay_port_v4
    };

    let exe = shared
        .tracker
        .lookup(pid)
        .map(|p| p.exe_path)
        .unwrap_or_else(|| format!("pid:{pid}"));

    shared.flows_redirected.fetch_add(1, Ordering::Relaxed);
    let net = addr.network();
    debug!(
        pid,
        exe = %exe,
        src = %conn.src,
        dst = %conn.dst,
        if_idx = net.if_idx,
        relay_port,
        target = ?flow_target,
        "SYN REDIRECTED to relay"
    );
    let flow = shared.flows.insert(FlowInsert {
        client_ip: meta.src_ip,
        client_port: meta.src_port,
        dst_ip: meta.dst_ip,
        dst_port: meta.dst_port,
        relay_peer_ip_override: None,
        pid,
        app_id,
        target: flow_target,
        exe,
    });
    shared
        .flow_ifidx
        .insert(flow.id, (net.if_idx, net.sub_if_idx));
    if rewrite_client_to_relay(pkt, &meta, relay_port).is_some() {
        addr.set_outbound(false);
        PacketOutcome::SendModified
    } else {
        PacketOutcome::SendUnchanged
    }
}

fn dispatch_syn_with_pid(shared: &Shared, pkt: &mut [u8], addr: &mut WinDivertAddress, pid: u32) {
    let Some(meta) = parse_ip_tcp(pkt) else {
        let _ = shared.net_handle.send_one(pkt, addr);
        return;
    };
    match apply_syn_decision(shared, pkt, addr, meta, pid) {
        PacketOutcome::SendUnchanged => {
            if let Err(code) = shared.net_handle.send_one(pkt, addr) {
                if !shared.stop_flag.load(Ordering::Acquire) {
                    warn!(win32_error = code, "pending SYN Direct send_one failed");
                }
            }
        }
        PacketOutcome::SendModified => {
            shared.wd_lib.calc_checksums(pkt, addr);
            if let Err(code) = shared.net_handle.send_one(pkt, addr) {
                if !shared.stop_flag.load(Ordering::Acquire) {
                    warn!(win32_error = code, "pending SYN Modified send_one failed");
                }
            }
        }
        PacketOutcome::SendRst(mut rst) => {
            addr.set_outbound(false);
            addr.set_checksum_flags(false, false, false);
            shared.wd_lib.calc_checksums(&mut rst, addr);
            if let Err(code) = shared.net_handle.send_one(&rst, addr) {
                if !shared.stop_flag.load(Ordering::Acquire) {
                    warn!(win32_error = code, "pending SYN RST send_one failed");
                }
            }
        }
        PacketOutcome::DropOrParked => {}
    }
}

fn adapter_can_route_ipv6(shared: &Shared, adapter_id: &str, dst: Ipv6Addr) -> bool {
    let mut guard = shared
        .adapter_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let needs_refresh = guard
        .as_ref()
        .is_none_or(|(ts, _)| ts.elapsed() >= Duration::from_secs(2));
    if needs_refresh {
        let list = pb_procinfo::list_network_adapters();
        *guard = Some((Instant::now(), list));
    }
    guard
        .as_ref()
        .and_then(|(_, list)| list.iter().find(|a| a.id == adapter_id))
        .is_some_and(|info| info.can_route_ipv6(dst))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_event_ids_are_monotonic_and_js_safe() {
        const JS_MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
        let a = next_blocked_event_id();
        let b = next_blocked_event_id();
        let c = next_blocked_event_id();
        assert!(a >= BLOCKED_EVENT_ID_BASE);
        assert_eq!(b, a + 1);
        assert_eq!(c, b + 1);
        assert!(c < JS_MAX_SAFE_INTEGER);
    }
}
