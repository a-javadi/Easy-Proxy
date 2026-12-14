# Easy-Proxy Architecture

## 1. Design Principles

1. **Zero system-wide changes:** No TUN adapter, no Windows system proxy changes, no routing-table changes, and no runtime routing mutations. Closing the UI (in helper mode) or stopping the engine immediately restores normal networking.
2. **OS-independent core (`pb-core`, `pb-proxy`, `pb-relay`):** All configuration, rule evaluation, process ancestry logic, flow table, proxy clients, domain sniffing, and `Engine` orchestration live in pure cross-platform Rust testable via `MockInterceptor`.
3. **Narrow `Engine` boundary:** The CLI (`pb-cli`), privileged service (`pb-service` / `easy-proxy-service.exe`), and GUI (`app/src-tauri` / `Easy-Proxy.exe`) interact with the engine exclusively through `pb_relay::Engine` and `pb_core::Event`.
4. **Privilege separation & zero-plaintext-secrets:** The desktop UI runs non-elevated (`asInvoker`) and owns `%APPDATA%\Easy-Proxy\config\config.json` plus Windows Credential Manager; the elevated `easy-proxy-service.exe` daemon holds only zeroized in-memory credentials (`ServiceCredentials`), `Engine`, and `WinDivertInterceptor` across a DACL-hardened Named Pipe.
5. **Fail-closed & safe-by-default:** Dead/missing proxies reset the client (`SO_LINGER = 0`) instead of silently falling back to direct connections. The local relay rejects any connection not present in `FlowTable` with a matching local interface address.
6. **Hang safety:** Because WinDivert inspects outbound TCP packets in user mode, a dedicated OS-thread `Watchdog` monitors per-worker `busy_since` atomic timestamps and releases all WinDivert handles if any worker stalls for > 2 seconds.

---

## 2. Crate Dependency Graph

```mermaid
flowchart TD
    Core["pb-core (config, rules, flow table, tracker, events, traits)"]
    Proxy["pb-proxy (SOCKS5, HTTP CONNECT, URL parser, health check)"]
    Proc["pb-procinfo (Windows Toolhelp, ETW ProcessMonitor, TCP tables)"]
    Relay["pb-relay (SNI/Host sniffer, dual-stack TCP relay, Engine API)"]
    Intercept["pb-intercept (MockInterceptor, IPv4/v6 packet helpers, WinDivert)"]
    Service["pb-service (easy-proxy-service: SCM service, helper, Named Pipe RPC)"]
    Cli["pb-cli (headless CLI, mock proxies, bench, fuzz)"]
    Gui["app/src-tauri (Easy-Proxy: non-elevated Tauri v2 desktop UI)"]
    Fuzz["fuzz/ (standalone libfuzzer-sys cargo-fuzz workspace)"]

    Proxy --> Core
    Proc --> Core
    Relay --> Core
    Relay --> Proxy
    Intercept --> Core
    Intercept --> Proc
    Service --> Core
    Service --> Proxy
    Service --> Proc
    Service --> Relay
    Service --> Intercept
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
    Gui --> Service
    Fuzz --> Proxy
    Fuzz --> Relay
    Fuzz --> Intercept
```

---

## 3. M5 Privilege Split & Named Pipe IPC (`pb-service`)

Milestone M5 splits Easy-Proxy into an unprivileged desktop UI process and an elevated packet-interception daemon:

```mermaid
flowchart LR
    subgraph UserSession["Standard User Session (non-elevated asInvoker)"]
        UI["Easy-Proxy.exe (Tauri v2 UI)"]
        Cfg["%APPDATA%\\Easy-Proxy\\config\\config.json"]
        CredMan["Windows Credential Manager (keyring)"]
        UI <--> Cfg
        UI <--> CredMan
    end

    subgraph IPC["Windows Named Pipe (JSON-RPC v1, SDDL DACL)"]
        Pipe["Named Pipe: EasyProxyService or EasyProxyHelper-PID"]
    end

    subgraph Elevated["Elevated / SYSTEM Process"]
        Svc["easy-proxy-service.exe (--service | --helper | --standalone)"]
        MemCreds["ServiceCredentials (DashMap + Zeroizing)"]
        Eng["pb_relay::Engine + ProcessTracker + WinDivertInterceptor"]
        Svc --> MemCreds
        Svc --> Eng
    end

    UI <-->|"Line-delimited JSON-RPC + Event stream"| Pipe
    Pipe <--> Svc
```

Windows Named Pipe object paths: `\\.\pipe\EasyProxyService` (Windows Service / standalone) and `\\.\pipe\EasyProxyHelper-<pid>` (on-demand elevated helper).

### 3.1 Process Responsibilities

- **`Easy-Proxy.exe` (`app/src-tauri`, `asInvoker` manifest):**
  - Embeds `<requestedExecutionLevel level="asInvoker" uiAccess="false" />` while retaining `Microsoft.Windows.Common-Controls` `6.0.0.0` (`TaskDialogIndirect` / `rfd`).
  - Owns `%APPDATA%\Easy-Proxy\config\config.json` (`Config::default_path()`, atomic `.tmp` + `.bak` writes) and Windows Credential Manager (`keyring` service `"Easy-Proxy"`, key `"proxy:<uuid>"`, with legacy `"AppRoute"` read/cleanup fallback).
  - Connects via `pb_service::PipeClient` to `\\.\pipe\EasyProxyService` on launch (if the installed Windows service is running), or launches `easy-proxy-service.exe --helper --pipe \\.\pipe\EasyProxyHelper-<pid> --allowed-sid <USER_SID> --exit-on-disconnect` via `ShellExecuteW("runas")` for portable/uninstalled runs. If launched manually as Administrator without a service pipe, it retains an in-process `Engine` fallback.
- **`easy-proxy-service.exe` (`crates/pb-service`):**
  - **`--service`**: Runs as a `SERVICE_WIN32_OWN_PROCESS` Windows Service (`EasyProxyService`) via SCM (`StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW` / `SetServiceStatus`). Handles `SERVICE_CONTROL_STOP` and `SERVICE_CONTROL_SHUTDOWN` by stopping `Engine` and releasing WinDivert handles before reporting `SERVICE_STOPPED`. Logs daily-rotated files to `%ProgramData%\Easy-Proxy\logs\easy-proxy-service.log*`.
  - **`--helper`**: Runs out-of-process elevated with `--pipe`, `--allowed-sid`, and `--exit-on-disconnect` (exits cleanly after a 2-second grace window once all clients disconnect or on `RpcMethod::Shutdown`). Logs to `%LOCALAPPDATA%\Easy-Proxy\logs\easy-proxy-service.log*`.
  - **`--standalone`**: Foreground console mode for local diagnostics and testing.
  - **`ServiceRuntime` & `ServiceCredentials`**: Holds `ArcSwap<Config>`, `ProcessTracker`, optional `ProcessMonitor`, `Engine`, `WinDivertInterceptor` (or `MockInterceptor` via `ServiceRuntime::with_mock`), cached `DashMap<Uuid, ProxyHealth>`, a 500 ms loop-guard refresh task (`find_local_tcp_listener_pids`), and the `netsh advfirewall` `"Easy-Proxy Local Relay"` rule updater. `ServiceCredentials` (`DashMap<String, Zeroizing<String>>`) implements `pb_relay::CredentialStore` strictly in memory, zeroizes passwords on overwrite/removal/drop (`zeroize`), redacts `Debug`, and never writes secrets to disk or logs.

### 3.2 Named Pipe Security & Protocol (`crates/pb-service/src/pipe.rs`, `protocol.rs`)

- **Pipe creation hardening:**
  - `reject_remote_clients(true)` (`PIPE_REJECT_REMOTE_CLIENTS`) on every pipe instance to block SMB/network clients.
  - `first_pipe_instance(true)` (`FILE_FLAG_FIRST_PIPE_INSTANCE`) on the initial instance to prevent pipe-squatting.
  - Protected SDDL DACL built via `ConvertStringSecurityDescriptorToSecurityDescriptorW` (with `LocalFree` RAII cleanup and strict `validate_sid_str` grammar validation `S-1-<auth>-<subauth>...`):
    - With an allowed user SID: `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<USER_SID>)` (`LocalSystem`, `Built-in Administrators`, and strictly that user SID).
    - Fallback when omitted: `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)` (`LocalSystem`, `Built-in Administrators`, and `Interactive` logged-on user).
    - Precedence in `resolve_effective_allowed_sid`: CLI `--allowed-sid` -> `HKLM\Software\Easy-Proxy\AllowedUserSid` (`REG_SZ`, in `--service` mode) -> `IU` fallback.
- **Wire protocol (`PROTOCOL_VERSION = 1`, `MAX_FRAME_BYTES = 4 * 1024 * 1024` / 4 MiB):**
  - Line-delimited UTF-8 JSON frames (`RpcFrame::Request`, `RpcFrame::Response`, `RpcFrame::Event`) handled by `encode_frame`, `decode_frame`, and `read_bounded_frame`.
  - Supported `RpcMethod` operations: `Hello`, `ApplyConfig`, `StartEngine`, `StopEngine`, `GetStatus`, `TestProxy`, `TestAllProxies`, `TestProxyDraft`, `GetChildrenTree`, `EnsureFirewallRule`, and `Shutdown` (custom `Debug` redacts all credential maps and draft passwords).
  - Server-pushed `RpcFrame::Event(Event)` notifications stream `EngineState`, `Connection`, `Stats`, `ProxyHealth`, and `Warning` live to connected clients.

---

## 4. Rule Engine, Global Default Rule & Child Process Tree

### 4.1 `RuleEngine::decide` Evaluation Order (`crates/pb-core/src/rules.rs`)

`RuleEngine` stores compiled rules (`CompiledRules`) and `local_proxy_pids` in `ArcSwap` for lock-free hot-path reads and atomic hot-reload (`apply_config`):

1. **Loop guard (mandatory):**
   - `pid == 0`, `own_pid`, and Windows `pid == 4` -> `Decision::Direct`.
   - Any PID in `local_proxy_pids` (processes listening on configured loopback proxy ports) -> `Decision::Direct` (emits one `Event::Warning` per PID if that process had a non-`Direct` explicit rule).
2. **Destination bypasses:**
   - Loopback, link-local, multicast, broadcast, and unspecified addresses -> `Decision::Direct`.
   - Private LAN ranges (RFC 1918, CGNAT `100.64.0.0/10`, IPv6 ULA) -> `Decision::Direct` unless `settings.proxy_lan` is `true`.
   - Any destination matching `settings.bypass_cidrs` -> `Decision::Direct`.
3. **Process & child-rule lookup (`ProcessTracker::lookup_match`):**
   - Resolves `(matched_app, matched_child_rule)` without heap allocations.
4. **Target precedence (including Global Default Rule):**
   - If matched to `(app_id, child_rule_id)`: use `child_targets[(app_id, rid)]` if present, else `app_targets[app_id]`, else `settings.default_target`.
   - If unmatched (or unknown PID): use **`settings.default_target`** (`app_id: None`). By default `settings.default_target` is `Target::Direct`; setting it to `Target::Proxy(id)` enables global default routing (with per-app `Direct` / `Block` / alternate `Proxy` exceptions), and `Target::Block` enables strict allow-list mode.
5. **Target execution:**
   - `Target::Direct` -> `Decision::Direct`.
   - `Target::Block` -> `Decision::Block` (drops SYN and injects inbound `RST|ACK`).
   - `Target::Proxy(proxy_id)` -> if `proxy_id` exists in `proxy_ids`, `Decision::Proxy { proxy_id, app_id }`; otherwise if `settings.fail_closed` is `true`, returns `Decision::Block` and emits a warning (`warned_missing_default` limits missing-default-proxy warnings to once per `apply_config`).

### 4.2 Child Process Tree & Per-Parent Overrides (`crates/pb-core/src/tracker.rs`)

- **Creation-time ancestry (`ProcessKey { pid, creation_time }`):** `ProcessTracker` tracks parent-child chains using `(pid, creation_time)` keys (preventing PID-reuse misattribution) and retains exited ancestors while live descendants still reference them (`gc_dead_locked`), up to `MAX_ANCESTOR_DEPTH = 128`.
- **Per-parent `ChildRule` overrides (`AppEntry.child_rules`):**
  - Each `AppEntry` holds `include_children: bool` and `child_rules: Vec<ChildRule>` (`{ id, exe_path, display_name, target }`).
  - `TrackerRuleMap` matches full normalized paths (`child_rules_by_path`) first and basename-only patterns (`child_rules_by_name`, e.g., `"python.exe"`, `"ssh.exe"`) second.
  - **Precedence (`compute_match_locked`):**
    1. An exact top-level `AppEntry.exe_path` match **always** wins (`matched_child_rule = None`), isolating that process and its subtree under the top-level entry.
    2. Otherwise, if the parent's `matched_app` has `include_children = true`, `match_child_rule(parent_app, exe_path_norm)` is checked; if no explicit `ChildRule` matches, the child inherits `(parent_app, parent.matched_child_rule)` so grandchildren inherit their immediate parent's override.
- **Bounded recent child history & tree snapshot:**
  - On process exit, children under a configured parent app are recorded in `recent_children` capped at `MAX_RECENT_CHILDREN_PER_APP = 64` per parent app (evicting oldest by `(last_seen, last_seq, exe_key)`).
  - `ProcessTracker::child_tree_snapshot(&Config) -> Vec<AppChildGroup>` aggregates live PIDs and recent exited children per `app_id` into `ChildProcessNode` entries (with `depth`, `parent_exe_path`, `active_pids`, `is_running`, `override_rule_id`, `effective_target`, and `has_global_rule`).

---

## 5. Windows Packet Data Path (WinDivert 2.2.2) & Zero-Allocation Hot Path

1. **`SOCKET` handle** (`SNIFF | RECV_ONLY`, `event == CONNECT and !loopback and (tcp or (udp and remotePort == 443))`):
   - Fires at WFP ALE connect authorization time *before* the TCP SYN leaves the stack.
   - Resolves brand-new PIDs off the network hot path via `OpenProcess` + `QueryFullProcessImageNameW` + `GetProcessTimes` + `NtQueryInformationProcess(ProcessBasicInformation)`, caching inaccessible/protected PIDs negatively.
   - Publishes `(local_port, remote_ip, remote_port, proto) -> pid` into `pid_map` (`DashMap`) and immediately dispatches parked SYNs in `PendingSynQueue` (512 cap, 50 ms deadline, `GetExtendedTcpTable` fallback).
2. **`NETWORK` handle** (`outbound and !loopback and (tcp or (udp and udp.DstPort == 443))`):
   - Batched `WinDivertRecvEx` / `WinDivertSendEx` across N worker threads (`BATCH_MAX = 16`).
   - **Zero-allocation fast path (M5 Wave 2A):**
     - `network_worker_loop` pre-allocates `pkt_buf` and `out_buf` to `BATCH_MAX * WINDIVERT_MTU_MAX` and `out_addrs` to `BATCH_MAX`, preventing hot-path buffer reallocations.
     - `packet_needs_handling` scans each packet once: if an entire batch consists of untouched `Direct` flows, `send_batch` re-injects `&pkt_buf[..recv_len]` with zero copies, zero heap allocations, and zero checksum recalculations; in mixed batches, untouched packets are copied verbatim without re-parsing.
     - `RuleEngine::decide` calls `ProcessTracker::lookup_match(pid)` (returning Copy-only UUIDs rather than cloning `exe_path_norm: String`), and `apply_syn_decision` avoids allocating `exe` strings on `Decision::Direct` or bypassed IPv6 flows.
   - **Redirected flows (streamdump reflection):**
     - Outbound app packet `C_ip:C_port -> D_ip:D_port` is rewritten to inbound `D_ip:C_port -> C_ip:R_port`.
     - Outbound relay packet `C_ip:R_port -> D_ip:C_port` is rewritten to inbound `D_ip:D_port -> C_ip:C_port` using the client SYN's preserved `(IfIdx, SubIfIdx)`.
   - **Blocked flows:** Drops SYN and injects an inbound IPv4/IPv6 TCP `RST|ACK` (`ack = syn.seq + 1`).
   - **QUIC policy:** Drops outbound UDP/443 packets for non-`Direct` apps when `block_quic_for_proxied` is enabled so browsers fall back to TCP.
3. **`RelayServer` (`pb-relay`):**
   - Accepts on `0.0.0.0:0` (and `[::]:0`), verifies `(local_ip, peer_ip, peer_port)` against `FlowTable`, sniffs TLS SNI or HTTP `Host` (read-only, up to `MAX_SNIFF_BYTES` = 16 KiB, skipping server-speaks-first ports), connects via `pb-proxy` (SOCKS5 / HTTP CONNECT), replays peeked bytes unchanged, and runs `copy_bidirectional`.
4. **Loop Guard:**
   - Excludes Easy-Proxy's own PID and any PID listening on a configured local loopback proxy port (discovered via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)`).

---

## 6. Parser Fuzzing & Benchmark Architecture

- **Standalone `fuzz/` workspace (`fuzz/Cargo.toml`, `libfuzzer-sys = "0.4"`):**
  - Four nightly `cargo fuzz` targets for Linux/macOS/WSL2: `fuzz_proxy_url`, `fuzz_sni_http`, `fuzz_packet`, and `fuzz_proxy_replies` (see [fuzz/README.md](../fuzz/README.md)).
- **In-repo Windows/CI mutation fuzzer (`pb-cli fuzz`):**
  - `cargo run -p pb-cli --release -- fuzz --seconds 5 --seed 0x00C0FFEE` exercises all five untrusted-input parser families (`parse_proxy_url`, `parse_tls_sni`, `parse_http_host`, `socks5_http_replies`, `packet_and_rst`) across bit-flip, interesting-byte overwrite, truncation, splicing, and boundary-length mutations, asserting zero panics and structural invariants.
- **3-tier benchmark (`pb-cli bench`):**
  - `cargo run -p pb-cli --release -- bench --megabytes 32` measures:
    1. `RuleEngine::decide` decision rate (`matched_proxy`, `overridden_child`, `unmatched_direct`),
    2. Pure-Rust `parse_ip_tcp` + `rewrite_client_to_relay` / `rewrite_relay_to_client` rate (IPv4 & IPv6), and
    3. End-to-end `Engine` + `MockInterceptor` + `RelayServer` + `SOCKS5` streaming throughput.
