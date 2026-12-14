# Easy-Proxy Architecture

## 1. Design Principles

1. **Zero system-wide changes:** No TUN adapter, no Windows system proxy changes, no routing-table changes, and no runtime firewall mutations. Closing or crashing Easy-Proxy immediately restores normal networking.
2. **OS-independent core (`pb-core`, `pb-proxy`, `pb-relay`):** All configuration, rule evaluation, process ancestry logic, flow table, proxy clients, domain sniffing, and `Engine` orchestration live in pure cross-platform Rust testable via `MockInterceptor`.
3. **Narrow `Engine` boundary:** The CLI (`pb-cli`), GUI (`app/src-tauri`), and future privileged service interact with the engine exclusively through `pb_relay::Engine` and `pb_core::Event`.
4. **Fail-closed & safe-by-default:** Dead/missing proxies reset the client (`SO_LINGER = 0`) instead of silently falling back to direct connections. The local relay rejects any connection not present in `FlowTable` with a matching local interface address.
5. **Hang safety:** Because WinDivert inspects outbound TCP packets in user mode, a dedicated OS-thread `Watchdog` monitors per-worker `busy_since` atomic timestamps and releases all WinDivert handles if any worker stalls for > 2 seconds.

---

## 2. Crate Dependency Graph

```mermaid
flowchart TD
    Core["pb-core (config, rules, flow table, tracker, events, traits)"]
    Proxy["pb-proxy (SOCKS5, HTTP CONNECT, URL parser, health check)"]
    Proc["pb-procinfo (Windows Toolhelp, ETW ProcessMonitor, TCP tables)"]
    Relay["pb-relay (SNI/Host sniffer, dual-stack TCP relay, Engine API)"]
    Intercept["pb-intercept (MockInterceptor, IPv4/v6 packet helpers, WinDivert)"]
    Cli["pb-cli (headless CLI, mock proxies, benchmark)"]
    Gui["app/src-tauri (Tauri v2 thin wrapper — M3)"]

    Proxy --> Core
    Proc --> Core
    Relay --> Core
    Relay --> Proxy
    Intercept --> Core
    Intercept --> Proc
    Cli --> Core
    Cli --> Proxy
    Cli --> Proc
    Cli --> Relay
    Cli --> Intercept
    Gui --> Core
    Gui --> Proxy
    Gui --> Proc
    Gui --> Relay
    Gui --> Intercept
```

---

## 3. Windows Packet Data Path (WinDivert 2.2.2)

1. **`SOCKET` handle** (`SNIFF | RECV_ONLY`, `event == CONNECT and !loopback and (tcp or (udp and remotePort == 443))`):
   - Fires at WFP ALE connect authorization time *before* the TCP SYN leaves the stack.
   - Resolves brand-new PIDs off the network hot path via `OpenProcess` + `QueryFullProcessImageNameW` + `GetProcessTimes` + `NtQueryInformationProcess(ProcessBasicInformation)`, caching inaccessible/protected PIDs negatively.
   - Publishes `(local_port, remote_ip, remote_port, proto) -> pid` into a short-lived `DashMap` and immediately dispatches any parked SYNs waiting in `PendingSynQueue`.
2. **`NETWORK` handle** (`outbound and !loopback and (tcp or (udp and udp.DstPort == 443))`):
   - Batched `WinDivertRecvEx` / `WinDivertSendEx` across N worker threads.
   - **Fast path:** If every packet in a batch belongs to an untouched direct flow, re-injects the entire batch with zero copies, zero allocations, and zero checksum recalculations.
   - **Redirected flows (streamdump reflection):**
     - Outbound app packet `C_ip:C_port -> D_ip:D_port` is rewritten to inbound `D_ip:C_port -> C_ip:R_port`.
     - Outbound relay packet `C_ip:R_port -> D_ip:C_port` is rewritten to inbound `D_ip:D_port -> C_ip:C_port`.
   - **Blocked flows:** Drops SYN and injects an inbound IPv4/IPv6 TCP `RST|ACK` (`ack = syn.seq + 1`).
   - **QUIC policy:** Drops outbound UDP/443 packets for proxied/blocked apps so browsers fall back to TCP.
3. **`RelayServer` (`pb-relay`):**
   - Accepts on `0.0.0.0:0` (and `[::]:0`), verifies `(local_ip, peer_ip, peer_port)` against `FlowTable`, sniffs TLS SNI or HTTP `Host` (read-only, up to 16 KiB, skipping server-speaks-first ports), connects via `pb-proxy` (SOCKS5 / HTTP CONNECT), replays peeked bytes unchanged, and runs `copy_bidirectional`.
4. **Loop Guard:**
   - Excludes AppRoute's own PID and any PID listening on a configured local loopback proxy port (discovered via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)`).
