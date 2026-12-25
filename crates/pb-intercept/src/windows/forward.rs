//! Windows `WINDIVERT_LAYER_NETWORK_FORWARD` worker for Proxied Hotspot (Phase 3).
//!
//! Opened strictly when `config.hotspot.enabled && config.hotspot.proxy_target != Target::Direct`.
//! Intercepts forwarded IPv4 TCP/UDP packets from Hotspot clients (`192.168.137.2..=254`),
//! redirects TCP into the existing `pb-relay` listener (supporting single proxies, proxy chains,
//! and outbound NIC pinning), drops QUIC (`UDP/443`), optionally answers `UDP/53` through the
//! configured Hotspot `DnsServer`, and applies `client_udp_policy` to remaining UDP.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use ipnet::{IpNet, Ipv4Net};
use pb_core::flow::FlowInsert;
use pb_core::{FlowTarget, Target};
use tracing::{info, warn};

use crate::forward_policy::{
    build_forward_filter, classify_hotspot_udp, hotspot_client_subnet, hotspot_gateway_ip,
    is_bypassed_destination, is_hotspot_client_ip, rewrite_forward_client_to_relay,
    ForwardClientKey, ForwardFlowInsert, ForwardUdpAction,
};
use crate::packet::{
    build_rst_from_syn, build_udp_response_packet, extract_udp_payload, packet_wire_len,
    parse_ip_tcp, parse_ip_udp,
};
use crate::windows::windivert_ffi::{
    WinDivertAddress, WinDivertHandle, WINDIVERT_LAYER_NETWORK_FORWARD, WINDIVERT_MTU_MAX,
    WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
};
use crate::windows::Shared;

/// Starts the optional `NETWORK_FORWARD` handle + worker thread when Proxied Hotspot is enabled.
pub(super) fn maybe_start_forward_worker(
    shared: Arc<Shared>,
) -> Option<(Arc<WinDivertHandle>, JoinHandle<()>)> {
    let cfg = shared.live_config.load();
    if !cfg.hotspot.enabled || cfg.hotspot.proxy_target == Target::Direct {
        return None;
    }

    let subnet = hotspot_client_subnet(None)?;
    let filter = build_forward_filter(subnet);
    let fwd_handle = match shared
        .wd_lib
        .open(&filter, WINDIVERT_LAYER_NETWORK_FORWARD, 0, 0)
    {
        Ok(h) => Arc::new(h),
        Err(err) => {
            warn!(error = %err, "failed to open WinDivert NETWORK_FORWARD handle for Proxied Hotspot");
            shared.events.emit(pb_core::Event::Warning(format!(
                "Could not start Proxied Hotspot packet forwarder (NETWORK_FORWARD): {err}"
            )));
            return None;
        }
    };

    let _ = fwd_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 2048);
    let _ = fwd_handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 1000);
    let _ = fwd_handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 2 * 1024 * 1024);

    info!(filter = %filter, "WinDivert NETWORK_FORWARD Proxied Hotspot worker started");

    let handle_c = Arc::clone(&fwd_handle);
    let thread = thread::Builder::new()
        .name("pb-wd-forward".into())
        .spawn(move || forward_worker_loop(shared, handle_c, subnet))
        .ok()?;

    Some((fwd_handle, thread))
}

fn forward_worker_loop(shared: Arc<Shared>, fwd_handle: Arc<WinDivertHandle>, subnet: Ipv4Net) {
    let gateway_ip = hotspot_gateway_ip(subnet);
    let mut pkt_buf = vec![0u8; WINDIVERT_MTU_MAX];
    let mut addrs = [WinDivertAddress::default(); 8];

    while !shared.stop_flag.load(Ordering::Acquire) {
        let Ok((recv_len, addr_count)) = fwd_handle.recv_batch(&mut pkt_buf, &mut addrs) else {
            if shared.stop_flag.load(Ordering::Acquire) {
                break;
            }
            continue;
        };

        let mut offset = 0usize;
        for addr in addrs.iter().take(addr_count) {
            let Some(wlen) = packet_wire_len(&pkt_buf[offset..recv_len]) else {
                break;
            };
            let pkt = &mut pkt_buf[offset..offset + wlen];
            offset += wlen;

            handle_forwarded_packet(&shared, &fwd_handle, pkt, *addr, subnet, gateway_ip);
        }
    }
}

fn handle_forwarded_packet(
    shared: &Arc<Shared>,
    fwd_handle: &Arc<WinDivertHandle>,
    pkt: &mut [u8],
    addr: WinDivertAddress,
    subnet: Ipv4Net,
    gateway_ip: std::net::Ipv4Addr,
) {
    let cfg = shared.live_config.load();
    let bypass: Vec<IpNet> = cfg
        .settings
        .bypass_cidrs
        .iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .collect();

    if let Some(meta) = parse_ip_tcp(pkt) {
        if meta.is_ipv6 || !is_hotspot_client_ip(meta.src_ip, subnet) {
            let _ = fwd_handle.send_one(pkt, &addr);
            return;
        }
        if is_bypassed_destination(meta.dst_ip, cfg.settings.proxy_lan, &bypass) {
            let _ = fwd_handle.send_one(pkt, &addr);
            return;
        }

        let (IpAddr::V4(client_ip), IpAddr::V4(dst_ip)) = (meta.src_ip, meta.dst_ip) else {
            let _ = fwd_handle.send_one(pkt, &addr);
            return;
        };

        let flow_target = match &cfg.hotspot.proxy_target {
            Target::Direct => {
                let _ = fwd_handle.send_one(pkt, &addr);
                return;
            }
            Target::Block => {
                if meta.is_syn_only() {
                    if let Some(mut rst) = build_rst_from_syn(pkt) {
                        let mut rst_addr = addr;
                        rst_addr.set_outbound(false);
                        rst_addr.set_checksum_flags(false, false, false);
                        shared.wd_lib.calc_checksums(&mut rst, &mut rst_addr);
                        let _ = fwd_handle.send_one(&rst, &rst_addr);
                    }
                }
                return;
            }
            Target::Proxy(pid) => FlowTarget::Proxy(*pid),
            Target::Adapter(aid) => FlowTarget::Adapter(aid.clone()),
        };

        let c_key = ForwardClientKey {
            client_ip,
            client_port: meta.src_port,
            dst_ip,
            dst_port: meta.dst_port,
        };
        let net_data = addr.network();
        let entry = match shared.forward_table.lookup_client(&c_key) {
            Some(e) => e,
            None => {
                if !meta.is_syn_only() {
                    let _ = fwd_handle.send_one(pkt, &addr);
                    return;
                }
                shared.flows.insert(FlowInsert {
                    client_ip: IpAddr::V4(gateway_ip),
                    client_port: meta.src_port,
                    dst_ip: IpAddr::V4(dst_ip),
                    dst_port: meta.dst_port,
                    relay_peer_ip_override: Some(IpAddr::V4(client_ip)),
                    pid: 0,
                    app_id: None,
                    target: flow_target,
                    exe: format!("hotspot:{client_ip}"),
                });
                shared.forward_table.insert(ForwardFlowInsert {
                    client_ip,
                    client_port: meta.src_port,
                    orig_dst_ip: dst_ip,
                    orig_dst_port: meta.dst_port,
                    gateway_ip,
                    if_idx: net_data.if_idx,
                    sub_if_idx: net_data.sub_if_idx,
                })
            }
        };

        if rewrite_forward_client_to_relay(pkt, &meta, gateway_ip, shared.relay_port_v4).is_some() {
            let mut in_addr = addr;
            in_addr.set_outbound(false);
            in_addr.set_network(entry.if_idx, entry.sub_if_idx);
            in_addr.set_checksum_flags(false, false, false);
            shared.wd_lib.calc_checksums(pkt, &mut in_addr);
            let _ = shared.net_handle.send_one(pkt, &in_addr);
        }
        return;
    }

    if let Some(udp) = parse_ip_udp(pkt) {
        if udp.is_ipv6 || !is_hotspot_client_ip(udp.src_ip, subnet) {
            let _ = fwd_handle.send_one(pkt, &addr);
            return;
        }
        let dns_id = cfg.hotspot.dns_server_id;
        let action = classify_hotspot_udp(
            udp.dst_port,
            cfg.settings.block_quic_for_proxied,
            dns_id.is_some() && shared.dns_handler.is_some(),
            cfg.hotspot.client_udp_policy,
        );
        match action {
            ForwardUdpAction::PassThrough | ForwardUdpAction::DirectUdp => {
                let _ = fwd_handle.send_one(pkt, &addr);
            }
            ForwardUdpAction::DropQuic => {
                shared.quic_dropped.fetch_add(1, Ordering::Relaxed);
            }
            ForwardUdpAction::BlockUdp => {}
            ForwardUdpAction::ForwardDns => {
                if let (Some(id), Some(ref handler)) = (dns_id, &shared.dns_handler) {
                    if let Some((q_meta, payload)) = extract_udp_payload(pkt) {
                        let query = payload.to_vec();
                        let fwd_c = Arc::clone(fwd_handle);
                        let wd_lib = Arc::clone(&shared.wd_lib);
                        let mut reply_addr = addr;
                        reply_addr.set_outbound(false);
                        reply_addr.set_checksum_flags(false, false, false);
                        handler(
                            id,
                            query,
                            Box::new(move |resp_bytes| {
                                if let Some(mut resp_pkt) =
                                    build_udp_response_packet(&q_meta, &resp_bytes)
                                {
                                    wd_lib.calc_checksums(&mut resp_pkt, &mut reply_addr);
                                    let _ = fwd_c.send_one(&resp_pkt, &reply_addr);
                                }
                            }),
                        );
                        return;
                    }
                }
                let _ = fwd_handle.send_one(pkt, &addr);
            }
        }
        return;
    }

    let _ = fwd_handle.send_one(pkt, &addr);
}
