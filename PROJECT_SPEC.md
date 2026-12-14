# Easy-Proxy (formerly AppRoute) — Per-Application Proxy Router

> Final product name: **Easy-Proxy**.
> A tiny, Proxifier-like desktop tool: the user sees a list of applications, a list of proxy servers, and **draws a line between an app and a proxy**. Only the apps the user connected are forwarded. Everything else is untouched.

---

## 0. How to use this document (instructions for the AI agent)

1. Read the whole document before writing code.
2. Work **milestone by milestone** (section 16). Do not start milestone N+1 until the acceptance criteria of N pass.
3. **Milestone M0 is a go/no-go spike.** Prove the interception technique works before building anything else. If it fails, stop and report; fallback options are listed in section 8.7.
4. Prefer the defaults chosen here. Ask the human only about **product-level** questions (section 20). Technical choices: decide, then record the decision and the reason in `docs/DECISIONS.md`.
5. Keep `unsafe` code minimal, isolated in small modules, and commented with the invariant it relies on.
6. If your environment cannot run Windows-only code (WinDivert needs Windows + admin + a driver):
   - Put all Windows-specific code behind `#[cfg(windows)]`.
   - Make everything else (rules, relay, proxy clients, flow table, config, UI) fully testable on any OS through the `MockInterceptor` (section 8.6).
   - Provide `scripts/manual-test.ps1` so the human can run the Windows verification steps.
   - Never claim a Windows-only behavior "works" unless it was actually executed on Windows. State clearly what is verified and what is not.
7. CI: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `pnpm lint`, `pnpm typecheck`. Windows runner required for the Windows crates.
8. When unsure about an API detail (WinDivert, Win32, Tauri v2, React Flow), **read the official documentation** rather than guessing. WinDivert details in this document are a reference design, not a substitute for its manual and its `streamdump` sample.

---

## 1. Product summary

### 1.1 Problem
Windows' built-in proxy setting only affects applications that choose to respect it. Many apps (Go/Rust/Electron-based tools, IDE language servers, CLI tools, games, launchers) ignore it. System-wide VPN/TUN tools fix that by sending **everything** through one channel, which is not what we want.

### 1.2 Solution
A small app that intercepts outbound TCP connections **per process** and forwards only the selected processes to the selected proxy. Different apps can use different proxies; unselected apps connect directly.

### 1.3 Goals (v1)
- Windows 10/11 x64 first. Architecture ready for Linux/macOS later.
- **No TUN/virtual adapter. No system-wide proxy. No routing-table changes.** Only the traffic of selected apps is modified.
  - Honest caveat: on Windows every outbound TCP packet passes through the user-mode diverter and is re-injected unchanged when it is not selected. AppRoute's health therefore affects the whole machine; a watchdog (8.9) is mandatory.
- IPv4 and IPv6 TCP (IPv4 first; IPv6 from M2).
- Very simple GUI: app list → graphical connector → proxy.
- Multiple proxies (SOCKS5, HTTP CONNECT; with optional username/password), including **local proxies** such as `127.0.0.1:10808` (v2ray/Xray/Clash/Hiddify local inbound). This is a primary use case.
- Per-app target: one of `Proxy(x)`, `Direct`, `Block`.
- Live connection log, proxy latency/health indicators.
- Persian (RTL) and English UI.

### 1.4 Non-goals (v1)
- VPN / TUN / system-wide routing.
- UDP proxying (QUIC is blocked for proxied apps so they fall back to TCP; see 8.5).
- TLS interception/decryption. The only inspection allowed is peeking the plaintext TLS SNI or HTTP `Host` to learn the domain name (section 9.4). Never decrypt, never modify payloads.
- Writing a kernel driver. Use the signed WinDivert driver.
- Cloud accounts, telemetry, analytics. **No telemetry of any kind.**

---

## 2. Key scenarios (use these as acceptance tests)

| # | Scenario |
|---|---|
| S1 | User adds `Antigravity.exe` (an IDE with Go-based child processes that ignore proxy settings) and connects it to the local SOCKS5 proxy `127.0.0.1:10808`. The IDE and its child processes now reach the internet through that proxy. Chrome (not connected) still connects directly. |
| S2 | 10 proxies exist. App A → proxy 1, app B → proxy 2, app C → Direct, app D → Block. All four behave accordingly at the same time. |
| S3 | User changes an edge (A → proxy 3) while the engine is running. New connections of A use proxy 3 immediately; existing connections are not reset. |
| S4 | A proxy dies. Apps connected to it get connection errors (fail-closed). They are **not** silently sent direct. |
| S5 | User closes AppRoute (or it crashes). Network returns to normal for all apps, with no leftover state. |
| S6 | The local proxy client itself (e.g. `xray.exe` listening on `127.0.0.1:10808`) is added as an app, or is a child of a connected app. AppRoute never routes the proxy's own connections back into it (no loop) and shows a warning. |
| S7 | App D (Block) fails within ~1 s, not after a ~20 s SYN-retry timeout. The same applies to IPv6 attempts blocked by policy. |
| S8 | The packet loop stalls (simulated hang). Within a few seconds the watchdog releases the WinDivert handles and networking recovers for the whole machine. |

---

## 3. Architecture overview

```
┌────────────────────────── AppRoute process (elevated) ──────────────────────────┐
│                                                                                  │
│  GUI (Tauri webview: React + React Flow)                                         │
│      ▲ commands / events                                                         │
│      ▼                                                                           │
│  Engine API (pb-core)  ── config, rules, proxy registry, event bus, stats        │
│      │                                                                           │
│      ├── Interceptor (pb-intercept)   per-OS: WinDivert on Windows               │
│      │       captures outbound TCP, finds PID, asks rules, redirects to relay    │
│      │                                                                           │
│      ├── Rule engine (pb-core)        (pid → exe path → app → target)            │
│      │                                                                           │
│      ├── Process tracker (pb-procinfo) pid → app via ETW, child inheritance      │
│      │                                                                           │
│      ├── Watchdog                     releases WinDivert if packet loop stalls   │
│      │                                                                           │
│      ├── Flow table (pb-core)         NAT-like state shared by interceptor+relay │
│      │                                                                           │
│      └── Relay (pb-relay)  tokio TCP listener                                    │
│              accepts redirected flows → (sniff domain) → upstream proxy client   │
│              (pb-proxy: SOCKS5 / HTTP CONNECT) → bidirectional copy              │
└──────────────────────────────────────────────────────────────────────────────────┘
```

Design rule: **`pb-core` must not depend on the GUI or on any OS API.** The GUI talks to an `Engine` object through a narrow API (section 11), so that the engine can later be moved into a separate privileged service without redesign.

---

## 4. Tech stack

| Area | Choice |
|---|---|
| Language | Rust (stable, edition 2021 or later) |
| Async | `tokio` |
| GUI shell | Tauri v2 |
| GUI | React + TypeScript + Vite |
| Graph canvas | `@xyflow/react` (React Flow v12) |
| State | `zustand` |
| Styling | Tailwind CSS (+ Radix UI primitives) |
| i18n | `i18next` (fa, en); font **Vazirmatn** (OFL) bundled locally |
| Icons | `lucide-react` |
| Windows packet interception | WinDivert 2.x (via the `windivert`/`windivert-sys` crates if adequate; otherwise thin FFI) |
| Win32 | `windows` crate |
| Process events | ETW via `ferrisetw` (fallback: periodic Toolhelp snapshots) |
| Secrets | `keyring` crate (Windows Credential Manager) |
| Misc crates | `serde`, `serde_json`, `uuid`, `dashmap`, `arc-swap`, `socket2`, `thiserror`, `anyhow`, `tracing`, `tracing-subscriber`, `directories`, `ipnet` |
| Package manager (UI) | `pnpm` |

Licensing note: WinDivert is dual-licensed (LGPLv3 / GPLv2). Ship it as a separate dynamically loaded `WinDivert.dll` + `WinDivert64.sys` placed in the same directory as the executable, include its license text, and document this in `docs/THIRD_PARTY.md`. Choose the project's own license after reading it (see section 20).

---

## 5. Repository layout

```
approute/
├─ Cargo.toml                    # workspace
├─ crates/
│  ├─ pb-core/                   # config model, rules, flow table, engine, events (no OS deps)
│  ├─ pb-proxy/                  # async SOCKS5 + HTTP CONNECT clients, proxy URL parsing, health checks
│  ├─ pb-relay/                  # TCP relay listener, domain sniffing, copy loop, per-flow stats
│  ├─ pb-intercept/              # trait Interceptor + MockInterceptor + (windows) WinDivert impl
│  ├─ pb-procinfo/               # process enumeration, exe path, parent chain, icons, installed apps (cfg(windows))
│  └─ pb-cli/                    # headless CLI for testing: run engine from a JSON config, mock proxy servers
├─ app/
│  ├─ src-tauri/                 # Tauri app: thin command/event wrappers around Engine
│  └─ ui/                        # React + TS front-end
├─ scripts/
│  └─ manual-test.ps1            # Windows manual verification helper
├─ docs/
│  ├─ ARCHITECTURE.md
│  ├─ DECISIONS.md               # running log of technical decisions
│  └─ THIRD_PARTY.md
└─ README.md
```

---

## 6. Data model and persistence

### 6.1 Config (JSON, versioned)
Location: `%APPDATA%\AppRoute\config.json` (use the `directories` crate). Write atomically (temp file + rename). Include `"version": 1` and a migration path.

```rust
struct Config {
    version: u32,
    proxies: Vec<Proxy>,
    apps: Vec<AppEntry>,
    settings: Settings,
}

struct Proxy {
    id: Uuid,
    name: String,
    kind: ProxyKind,               // Socks5 | Http
    host: String,
    port: u16,
    username: Option<String>,
    credential_key: Option<String>, // key into Windows Credential Manager. NEVER store the password in config.json
    // stretch: via: Option<Uuid>   // proxy chaining
}

struct AppEntry {
    id: Uuid,
    exe_path: String,              // normalized full path, compare case-insensitively
    display_name: String,
    include_children: bool,        // default true
    target: Target,
    canvas: Option<(f32, f32)>,    // node position in the UI
}

enum Target { Direct, Block, Proxy(Uuid) }

struct Settings {
    default_target: Target,        // for apps with no rule. Always Direct in v1 (apps without a rule are never touched)
    proxy_lan: bool,               // default false: private/LAN/loopback/link-local/multicast destinations are never redirected
    bypass_cidrs: Vec<String>,     // extra destinations that always go direct
    block_quic_for_proxied: bool,  // default true
    ipv6_policy_for_proxied: Ipv6Policy, // Redirect (default from M2) | Block (reject with RST) | Direct
    domain_mode: DomainMode,       // Auto (default: use SNI/Host when found) | IpOnly
    sniff_timeout_ms: u32,         // default 200: how long the relay waits for client-first bytes
    sniff_skip_ports: Vec<u16>,    // default [21, 22, 23, 25, 110, 143, 587, 3306]: server-speaks-first, never wait
    fail_closed: bool,             // default true
    start_engine_on_launch: bool,
    autostart_with_windows: bool,
    language: String,              // "fa" | "en" | "system"
    theme: String,                 // "light" | "dark" | "system"
    test_url: String,              // default "http://cp.cloudflare.com/generate_204"
}
```

### 6.2 Secrets
Passwords live only in Windows Credential Manager (`keyring`). Export/import of config **excludes passwords**. Logs must never contain passwords; redact `user:pass@` in any URL printed.

### 6.3 Proxy URL import
Accept pasted URLs: `socks5://user:pass@host:port`, `socks5h://…` (treat as socks5 with domain forwarding), `http://user:pass@host:port`. Validate strictly and show a friendly error.

---

## 7. Decision engine (rules)

`decide(conn) -> Decision` is called from the interceptor's hot path. It must be **synchronous, allocation-light and lock-free for reads** (store the compiled `RuleSet` in an `ArcSwap`; replace it atomically when the config changes).

Order of evaluation for each *new* outbound TCP connection:

1. **Loop guard (mandatory).**
   - Connection owned by AppRoute's own PID → `Direct`.
   - Connection owned by a process that is listening on the host:port of any configured **local** proxy (loopback host) → `Direct`. Find the listener's owner with `GetExtendedTcpTable` (listening sockets); refresh it on config change and every few seconds. If that process matched a rule, emit one `Warning`. This prevents `xray.exe → relay → xray.exe` loops (scenario S6).
2. Destination is loopback / link-local / multicast / broadcast → `Direct`. Private LAN ranges (RFC1918, ULA) → `Direct` unless `proxy_lan`. Destination matches `bypass_cidrs` → `Direct`.
3. Look up the owning process in the **process tracker** (section 10.1) → `ProcInfo { exe_path, creation_time, matched_app }`. The tracker already resolved the path and the inherited app when the process was created, so this step is a map lookup, not a syscall.
4. Find the matching `AppEntry`:
   a. exact normalized `exe_path` match;
   b. else, use the app inherited from an ancestor with `include_children = true`, as recorded by the tracker. This works even if the parent has already exited;
   c. else no match.
5. No match → `Direct` (do not touch the connection).
6. Match → apply `Target`:
   - `Direct` → pass unchanged.
   - `Block` → **reject**: drop the SYN and inject a TCP RST back to the app (section 8.4). The app fails immediately instead of retrying SYNs for ~20 s (scenario S7).
   - `Proxy(id)` → redirect to the relay with `proxy_id` recorded in the flow table. If the proxy no longer exists → treat as `Block` (fail-closed) and emit an event.

Notes:
- Compare paths after normalization: lowercase, `\\?\` prefix removed, forward slashes converted, short (8.3) names expanded where possible.
- `decide()` must never perform blocking syscalls. If the tracker does not know the PID yet, the interceptor parks the SYN (section 8.3) while the tracker resolves it on its own thread.
- Tracker entries are keyed by `(pid, process_creation_time)` to survive PID reuse. When the rule set changes, recompute `matched_app` for all live processes from the stored ancestry.
- Hot reload: when the config changes the new `RuleSet` applies to **new** flows only. Existing flows keep the decision they started with.

---

## 8. Interception layer (Windows) — the core of the project

### 8.1 Interface (cross-platform contract)

```rust
pub trait Interceptor: Send + Sync {
    fn start(&self, ctx: InterceptCtx) -> Result<Box<dyn InterceptHandle>>;
}
pub trait InterceptHandle: Send {
    fn stop(self: Box<Self>);               // must be idempotent and restore normal networking
}
pub struct InterceptCtx {
    pub relay_port: u16,
    pub decider: Arc<dyn Decider>,          // fast sync decide(NewConn) -> Decision
    pub flows: Arc<FlowTable>,
    pub events: EventSink,
}
pub struct NewConn { pub pid: u32, pub src: SocketAddr, pub dst: SocketAddr }
pub enum Decision { Direct, Block, Proxy { proxy_id: Uuid, app_id: Uuid } }
```

### 8.2 Why WinDivert (and not TUN / system proxy / hooks)
- No virtual adapter, no routing-table changes; only chosen processes are affected.
- Works at packet level, so it does not matter whether an app respects proxy settings or what language/runtime it uses (Go, Rust, Electron, .NET, native).
- Signed driver exists; no need to write kernel code.
- Costs:
  - Needs Administrator rights.
  - Some antivirus products dislike packet-diverting drivers (see risks).
  - All outbound TCP passes through user mode, so a watchdog is required (8.9).
  - The firewall may treat redirected flows as inbound connections (8.10).

### 8.3 Components
1. **Socket-event handle (PID discovery)**: WinDivert `SOCKET` layer, opened with `SNIFF | RECV_ONLY`, filtered on `CONNECT` events for TCP, plus UDP to port 443 when QUIC blocking is on (check the docs for the exact filter syntax).
   - The CONNECT event is raised at the ALE connect-authorization point, **before** the SYN leaves the stack. It carries `processId`, the local/remote addresses and the ports.
   - Store `(local_addr, local_port, remote_addr, remote_port, proto) → (pid, timestamp)` in a short-lived concurrent map (e.g. `DashMap`, TTL ~30 s).
   - Do **not** use the `FLOW` layer for this. `FLOW_ESTABLISHED` fires only after the handshake completes, which is too late to redirect the SYN.
2. **Network handle (redirect)**: WinDivert `NETWORK` layer, filter roughly `outbound and not loopback and (tcp or (udp and udp.DstPort == 443))`.
   - IPv4 in M0; IPv4 + IPv6 from M2.
   - Multi-threaded receive (N worker threads on one handle) and batch receive/send (`WinDivertRecvEx` / `WinDivertSendEx`) for throughput.
   - No per-packet allocation on the fast path.
3. **Pending-SYN queue (PID race)**: the socket-event handle and the network handle are separate queues, so a SYN can occasionally arrive before its CONNECT event. In that case the worker **must not block**:
   - Park the SYN in a bounded queue with a deadline of ≤ 50 ms and keep processing other packets.
   - Release the SYN as soon as the CONNECT event arrives or the tracker resolves the PID.
   - At the deadline, fall back to `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` by 4-tuple (a socket in `SYN_SENT` is listed).
   - Still unknown → `Direct`; count it and log at debug. If the queue is full → `Direct`. Never drop.
4. **Process tracker** (`pb-procinfo`, section 10.1) answers `pid → ProcInfo` without syscalls on the hot path.
5. **Flow table** (`pb-core::FlowTable`) shared with the relay (see 8.4).
6. **Watchdog** (section 8.9).

### 8.4 Reference redirect algorithm (derived from WinDivert's `streamdump` sample — VERIFY EMPIRICALLY)

Notation for one flow: the app's socket is `C_ip:C_port → D_ip:D_port` (D = original destination). The relay listens on `0.0.0.0:R_port`.

For a packet from the network handle:

```
parse IP + TCP headers

# (a) packet produced by the relay, going back to the app
if tcp.src_port == R_port and src_ip is a local address:
    flow = flows.by_relay_peer(dst_ip = D_ip, dst_port = C_port)
    if flow:
        rewrite: src = (D_ip : D_port), dst = (C_ip : C_port)
        mark packet as inbound; recalc checksums; send
        update flow state on FIN/RST
        continue
    else: send unchanged

# (b) packet produced by the app, going out
if flow = flows.by_client(C_ip, C_port, D_ip, D_port):
    rewrite: src = (D_ip : C_port), dst = (C_ip : R_port)
    mark packet as inbound; recalc checksums; send
    update flow state on FIN/RST
    continue

# (c) a new connection attempt
if tcp.SYN and not tcp.ACK:
    pid = pid_lookup(C_port)            # section 8.3
    decision = decider.decide(NewConn{pid, src, dst})
    match decision:
        Direct -> send unchanged
        Block  -> drop the SYN, inject a RST to the app (see "Rejecting" below)
        Proxy  -> flows.insert(FlowEntry{client, orig_dst, pid, app_id, proxy_id, ...})
                  then apply rewrite (b) to this SYN and send
    continue

# (d) everything else
send unchanged
```

How the relay sees it: the redirected SYN appears to come from `D_ip:C_port` to `C_ip:R_port`. The relay accepts a connection whose **peer address is `(D_ip, C_port)`**, looks that pair up in the flow table, and thereby learns the original destination `(D_ip, D_port)`, the owning app and the target proxy.

Important details:
- **Checksums**: outbound packets may carry offloaded/incomplete checksums; always call `WinDivertHelperCalcChecksums` after rewriting.
- **Never redirect AppRoute's own connections** (relay → upstream proxy). Rule 1 of the decision engine handles it; additionally never redirect packets whose source port is in the relay's upstream socket set.
- **Collisions**: the relay-side key `(D_ip, C_port)` can in theory collide if one local port is reused toward the same IP with two different destination ports. If that is ever observed, allocate a synthetic per-flow source port instead of `C_port` and translate it back.
- **Flow lifetime**: remove entries after both directions have seen FIN/RST (plus a short grace), after an idle timeout (e.g., 5 min established, 30 s half-open), and cap the table size (evict oldest).
- **Security**: the relay listens on all interfaces (the rewritten packets are addressed to the machine's own LAN IP, not to 127.0.0.1). The relay **must immediately close any accepted connection whose peer is not in the flow table, or whose local address differs from the flow's `C_ip`**. It must never behave like an open proxy.
- **Handle lifecycle**: if the process dies, WinDivert handles close and normal networking resumes for new connections. Existing redirected flows will be reset. Document this and show a note in the UI when stopping.
- Read WinDivert's documentation about handle `layer`, `priority`, `flags`, the *impostor* flag and re-injection behavior, and make sure injected packets are not captured again in a loop.
- **Rejecting a connection** (Block, IPv6 policy `Block`, fail-fast): build an inbound packet from the SYN.
  - Swap the addresses and ports; flags `RST|ACK`, `seq = 0`, `ack = syn.seq + 1`, no payload.
  - Mark it inbound on the SYN's interface index, recalculate checksums and send it.
  - The app sees "connection refused" immediately. Verify in M0 that curl and a Go program fail in < 1 s.
- **IPv6** (M2): the same algorithm applies to IPv6 headers (`WinDivertHelperParsePacket` handles both). The relay also listens on `[::]` (a second listener, or one dual-stack socket). Implement it only after IPv4 is proven.

### 8.5 Other traffic policies for proxied apps
- **IPv6**: from M2, IPv6 TCP of proxied apps is redirected like IPv4 (`ipv6_policy_for_proxied = Redirect`).
  - `Block` **rejects** IPv6 SYNs with a RST so apps fall back to IPv4 quickly. Never silently drop them: Go and curl would wait for SYN retries.
  - `Direct` exists for troubleshooting only (it leaks).
  - Until IPv6 redirect is implemented (M0–M1), the effective policy is `Block`.
- **QUIC / UDP 443** (IPv4 and IPv6): if `block_quic_for_proxied`, drop UDP packets to port 443 from proxied processes. PIDs come from UDP socket events (8.3). Browsers race TCP against QUIC, so fallback is fast. If measurements show slow fallback, inject ICMP port-unreachable instead of dropping.
- **Other UDP** (DNS, etc.): pass through unchanged in v1 and document it as a known limitation.
- **DNS**: DNS queries are usually made by the system resolver service (different PID), so they cannot be attributed to the app. v1 does not hijack DNS. The leak is mitigated at connection level by *domain forwarding* (section 9.4). Fake-IP DNS is a stretch goal.

### 8.6 MockInterceptor (mandatory)
Implements `Interceptor` without any OS dependency. Tests and the CLI can push synthetic connections `(pid, exe_path, dst)` directly into the decision engine and hand the resulting TCP stream to the relay. This makes rules, flow table, relay, SNI sniffing, proxy clients and the Engine fully testable on Linux/macOS CI.

### 8.7 Fallbacks (use only if M0 fails)
1. Hook-based interception (inject a DLL that hooks `connect`, `WSAConnect`, `ConnectEx`, and `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)` so Go/.NET callers are covered). Costs: 32/64-bit helpers, protected processes, UWP, anti-cheat conflicts.
2. A WFP callout driver (ALE connect redirect). Costs: writing and signing a kernel driver. Out of scope unless the human decides otherwise.

### 8.8 Linux / macOS (later, keep trait-compatible)
- Linux: cgroup v2 + nftables `redirect` to the relay, original destination from `SO_ORIGINAL_DST`; or eBPF `cgroup/connect4/6`. Apps are launched into a cgroup (`systemd-run --scope`) or matched by executable.
- macOS: Network Extension (`NETransparentProxyProvider`); needs an Apple entitlement.

### 8.9 Watchdog (fail-safe, mandatory)
Every outbound TCP packet passes through AppRoute. A **hung** packet loop therefore stalls TCP for the whole machine, not just for proxied apps. Process exit is safe (the driver closes the handles); a hang is not.
- Each worker sets an atomic `busy_since` timestamp when it starts processing a batch and clears it after sending. Idle workers waiting in `Recv` are not "busy".
- A dedicated watchdog OS thread checks all workers every 500 ms. It is not a tokio task and shares no locks with the workers.
  - If any worker has been busy for more than 2 s, call `WinDivertShutdown` + `WinDivertClose` on all handles. Direct traffic resumes immediately; proxied flows are reset.
  - Then set the engine status to `Error("watchdog: packet loop stalled")`, emit a `Warning` and log diagnostics. No automatic restart loop (at most one automatic restart; after that, the user decides).
- Set the WinDivert queue parameters (`WINDIVERT_PARAM_QUEUE_LENGTH/TIME/SIZE`) to bounded values, so that when user mode falls behind, the driver drops packets instead of holding them indefinitely.
- Add a debug-only command that deliberately blocks a worker, used to test scenario S8.

### 8.10 Windows Firewall interaction (VERIFY IN M0)
Redirected SYNs are re-injected as **inbound** packets from a remote address (`D_ip`) to `C_ip:R_port`. They will probably traverse the inbound WFP/ALE layers. Windows Defender Firewall (or a third-party firewall) may block them or show an "allow access" prompt for AppRoute's listener.
- M0 must test this with the firewall **enabled** on all profiles (Domain, Private, Public).
- If the redirected SYNs are blocked, the preferred fix is **one static, program-scoped inbound allow rule** for `approute.exe` (TCP, all profiles), created via `INetFwPolicy2`:
  - The installer creates it; the uninstaller removes it. For development builds, `scripts/manual-test.ps1` creates and removes it.
  - It is static (not toggled at engine start/stop), so a crash cannot leave inconsistent state.
  - Record the decision in `docs/DECISIONS.md`.
- Relay security does not depend on this rule: the flow-table check (8.4) still rejects anything AppRoute did not redirect.
- Third-party firewalls or AV may still interfere. Detect when SYNs are redirected but the relay accepts nothing within a few seconds, and show an actionable warning.

---

## 9. Relay and upstream proxy clients

### 9.1 Relay (`pb-relay`)
- `tokio::net::TcpListener` on `0.0.0.0:0` (OS-chosen port) → reported to the interceptor as `relay_port`.
- For each accepted connection:
  1. Look up the flow by peer address; unknown peer → close immediately.
  2. Optionally sniff the domain (9.4).
  3. Connect to the upstream proxy of the flow (`pb-proxy`), perform the handshake for the target host:port.
  4. `copy_bidirectional` with byte counters (wrap the streams) and correct half-close handling.
  5. Emit `Connection` events (opened, closed, failed + reason, bytes).
- `TCP_NODELAY`, keepalive via `socket2`. Handshake timeout 10 s, connect timeout 10 s (configurable), no idle timeout by default.
- **Failure policy**: if the upstream connect or handshake fails and `fail_closed` is true → reset the client connection. Never fall back to a direct connection silently. (A per-app "fail open" option may be added later.)
- Concurrency limit (semaphore) with a sensible default (e.g., 4096) and a clear error when exceeded.

### 9.2 SOCKS5 client (`pb-proxy`)
RFC 1928 + RFC 1929 (username/password). Support CONNECT with address types IPv4, IPv6 and domain name. Methods offered: no-auth, and user/pass when configured. Map reply codes to readable errors.

### 9.3 HTTP CONNECT client
`CONNECT host:port HTTP/1.1` with `Host` and optional `Proxy-Authorization: Basic …`. Accept any `2xx` status. Be careful to not swallow bytes that the server sent after the response headers.

### 9.4 Domain sniffing (`domain_mode = Auto`)
Reason: apps often resolve names with the local (possibly poisoned or leaking) DNS and then connect by IP. Telling the proxy the **domain** lets the proxy resolve it itself.

- After accepting a flow, if `dst_port` is not in `sniff_skip_ports`, wait up to `sniff_timeout_ms` (default 200 ms) for the first client bytes.
  - Stop waiting as soon as there is enough data to decide. A ClientHello can span several segments (post-quantum key shares make it large), so read up to 16 KiB.
  - Ports in the skip list (server-speaks-first protocols) connect immediately with the IP target.
- If it looks like a TLS ClientHello → parse the `server_name` extension (SNI). If it looks like plain HTTP → read the `Host` header.
- If a valid domain is found → use it as the CONNECT target (SOCKS5 ATYP=domain / HTTP CONNECT host). Otherwise use the original IP.
- Buffer the peeked bytes and replay them to the upstream after the handshake.
- Cases with no SNI (ECH, raw IP, SSH/SMTP server-speaks-first protocols) automatically fall back to the IP.
- Hard rule: **read-only inspection of the first packet's plaintext fields; never decrypt or alter payloads.**
- Make the parser strictly bounds-checked and fuzz-test it (`cargo fuzz` or property tests).

### 9.5 Health check
`test_proxy(id)`: connect through the proxy to `settings.test_url` (default `http://cp.cloudflare.com/generate_204`), report `{ ok, latency_ms, error }`. Run on demand and periodically (e.g., every 60 s) while the engine runs. States: `Unknown`, `Ok`, `Slow`, `Down`.

---

## 10. Process information (`pb-procinfo`, Windows)

- Enumerate processes with the Toolhelp snapshot API or `NtQuerySystemInformation`; per process get PID, parent PID, creation time.
- Full image path via `QueryFullProcessImageNameW` with `PROCESS_QUERY_LIMITED_INFORMATION`. Protected/inaccessible processes → mark `unknown` and never match them.
- Display name from the file's version resource (`FileDescription`), fallback to file name.
- Icons: extract via shell APIs, convert to PNG, return as data URLs, cache on disk and in memory.
- Parent/child relationships come from the process tracker (10.1), with PID-reuse protection.
- UI list: running processes **grouped by exe path**; hide Windows system processes by default (toggle to show). Provide "Add executable…" (native file picker) and drag-and-drop of `.exe` files.
- Stretch: installed apps from Start Menu shortcuts and `App Paths` registry keys.

### 10.1 Process tracker (hot-path source of truth)
Walking the parent chain at connection time breaks when the parent has already exited (launchers, Electron helpers, shells, `cmd /c start`). Instead, track processes continuously and decide inheritance **when a child is created**.
- **Startup**: when the engine starts, take a full snapshot (Toolhelp). Build a table keyed by `(pid, creation_time)` → `{ parent_key, exe_path (normalized), matched_app }`.
- **Live updates**: subscribe to process start/stop events with ETW (`Microsoft-Windows-Kernel-Process` provider, e.g. through `ferrisetw`; the engine is already elevated). If ETW is unavailable, poll a snapshot every 500 ms and resolve unknown PIDs on demand.
- **On process start**: resolve the exe path immediately while the process is alive. Set `matched_app` to the exact path match, else to the parent's `matched_app` if that app has `include_children = true`.
- A parent candidate is valid only if its creation time is earlier than the child's (PID-reuse protection).
- Keep records of exited processes while live descendants still reference them; they are needed to recompute after rule changes. Garbage-collect them afterwards.
- **On rule change**: recompute `matched_app` for all live processes, in creation-time order.
- **Known limitation** (document it in the README and UI help): processes started through a broker are not children of the app. Examples: COM/`svchost`, UWP activation, "open with" through Explorer, services.

---

## 11. Engine API (the only surface the GUI uses)

```rust
impl Engine {
    fn new(config: Config, interceptor: Arc<dyn Interceptor>) -> Self;
    async fn start(&self) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    fn status(&self) -> EngineStatus;                 // Stopped | Starting | Running | Error(String)
    fn apply_config(&self, cfg: Config) -> Result<()>;// hot reload, atomic
    async fn test_proxy(&self, id: Uuid) -> ProxyHealth;
    fn subscribe(&self) -> broadcast::Receiver<Event>;
}

enum Event {
    EngineState(EngineStatus),
    Connection(ConnEvent),        // opened / updated / closed / failed
    Stats(StatsSnapshot),         // aggregated, ~1 s
    ProxyHealth { id: Uuid, health: ProxyHealth },
    Warning(String),
}
struct ConnEvent {
    id: u64, ts: DateTime, pid: u32, app_id: Option<Uuid>, exe: String,
    dst: SocketAddr, domain: Option<String>, target: Target,
    state: ConnState, bytes_up: u64, bytes_down: u64, error: Option<String>,
}
```

Tauri commands (thin wrappers, typed on both sides; consider `tauri-specta` for generated TS types):

```
list_processes() -> ProcessEntry[]          get_icon(exe_path) -> string
pick_executable() -> string | null
get_config() -> Config                      save_config(Config)
add_proxy / update_proxy / delete_proxy     import_proxy_url(url) -> Proxy
test_proxy(id) -> ProxyHealth
set_app_target(app_id, Target)              add_app(exe_path) / remove_app(app_id)
engine_start() / engine_stop() / engine_status()
```

Event throttling: batch connection events (≈100 ms) before sending to the webview; keep a ring buffer (e.g., 5,000 rows) in the UI. A flood of connections must never freeze the UI.

---

## 12. GUI specification

Goal: **very simple**. A non-technical user should understand it in 10 seconds: "pick apps on the left, pick where they go on the right, draw a line."

### 12.1 Main window wireframe

```
┌──────────────────────────────────────────────────────────────────────────┐
│  AppRoute            [ ● Running ]   [ Start / Stop ]        ⚙  🌐  🌓    │
├──────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│   APPS                                         PROXIES        [+ Proxy]  │
│   ┌──────────────┐                           ┌───────────────────┐       │
│   │ 🟦 Antigravity ●─────────────────────────●  Local v2ray      │ 12ms  │
│   └──────────────┘                      ┌────●  socks5 127.0.0.1:10808│    │
│   ┌──────────────┐                      │    └───────────────────┘       │
│   │ 🟧 Telegram    ●────────────────────┘    ┌───────────────────┐       │
│   └──────────────┘                           │  Office HTTP proxy │ 84ms │
│   ┌──────────────┐                           └───────────────────┘       │
│   │ 🟩 Chrome      ●─────────────────────────●  DIRECT (no proxy)         │
│   └──────────────┘                           ┌───────────────────┐       │
│   [+ Add apps]                               │  BLOCK            │       │
│                                              └───────────────────┘       │
├──────────────────────────────────────────────────────────────────────────┤
│ ▲ Connections (live)   time │ app │ destination │ via │ state │ ↑/↓      │
└──────────────────────────────────────────────────────────────────────────┘
```

A **List view** toggle in the top bar shows the same rules as a table: app | target dropdown | children toggle. Both views edit the same config. The canvas is the default view; the list view serves many apps, keyboard users and screen readers.

### 12.2 Canvas behavior (React Flow)
- Scale: with many apps, the app column scrolls and has a search box. Auto-layout groups apps by target to minimize crossing lines.
- Left column: **app nodes** (icon, name, small path tooltip, a "children included" toggle). Right column: **proxy nodes**, plus two fixed special nodes: **Direct** and **Block**.
- Each app node has exactly **one output handle** and may have **at most one outgoing edge**. Dragging a new connection from an app **replaces** its previous edge. An app with no edge is untouched (goes direct, no rule).
- Edge = rule. Creating, moving or deleting an edge calls `set_app_target` (debounced) and applies live if the engine is running.
- Proxy node shows: name, `type host:port`, health dot (grey/green/yellow/red), latency, a "Test" button and an overflow menu (edit/delete). Deleting a proxy that has edges asks for confirmation and turns those apps into `Block`... or removes the edges (ask the user in the dialog; default: remove edges).
- Edges animate while traffic flows; edge color follows the target type.
- The canvas container is always `dir="ltr"` (layout stays left→right) even in Persian; the text inside nodes and dialogs follows the UI language direction.
- Node positions are persisted (`canvas`). Auto-layout on first load.

### 12.3 Dialogs
- **Add apps**: searchable list of running apps (grouped by exe, with icons) with checkboxes + "Browse for .exe…" button + drop zone. Toggle "Show system processes".
- **Add/Edit proxy**: paste-a-URL box that fills the form, or manual fields (type, host, port, username, password), "Test connection" button with inline result.
- **Settings**: language, theme, start with Windows, start engine on launch, LAN handling, IPv6 policy, QUIC blocking, domain mode, fail-closed, bypass CIDRs, test URL, "Export/Import config (without passwords)".

### 12.4 Connections panel (bottom drawer, collapsed by default)
Virtualized table: time, app (icon+name), destination (`domain` if known else IP:port), via (proxy name / Direct / Blocked), state, ↑/↓ bytes. Filter box. "Pause" and "Clear". Clicking a row highlights the app node.

### 12.5 States and messages
- Not elevated → blocking banner explaining that Administrator rights are required, with a "Restart as Administrator" button.
- Driver failed to load → actionable message (blocked by antivirus? missing `.sys`? unsupported OS?) with a link to docs.
- First run → short 3-step empty-state hint: "1) Add apps 2) Add a proxy 3) Connect them and press Start".
- Tray icon (Tauri v2 tray): Start/Stop, Show window, Quit. Closing the window minimizes to tray (configurable).
- Stopping the engine shows: "Active proxied connections will be reset."
- Firewall suspected (8.10) → actionable banner explaining how to allow AppRoute.
- Loop guard triggered (S6) → warning on the affected app node: "This app is the proxy itself; its traffic stays direct."
- Watchdog fired (8.9) → error banner with "Restart engine" and "Open logs".

### 12.6 Visual design
Calm, minimal, lots of whitespace. Rounded cards, subtle shadows, light/dark themes. Accessible contrast, keyboard navigation for dialogs, no color-only status (use icons/text too). Bundle Vazirmatn for Persian and a clean sans for Latin. All strings via i18n files (`fa.json`, `en.json`); never hardcode UI text.

---

## 13. Privilege model and security

### 13.1 v1 (MVP)
Whole app runs elevated: embed a Windows manifest with `requestedExecutionLevel = requireAdministrator` through the Tauri build (`tauri-build` Windows attributes / `embed-resource`).

Autostart with elevation cannot use the normal `Run` registry key (it would prompt UAC at every login). Create a **Scheduled Task** that runs at logon with highest privileges instead.

### 13.2 Target architecture (v1.x, recommended)
Split into:
- `approute-service` (elevated Windows service or elevated helper) hosting Interceptor + Relay + Engine.
- Non-elevated Tauri UI talking to it over a **named pipe** with a DACL restricted to the installing user, using a small versioned JSON-RPC protocol (mirrors the Engine API in section 11).
Because the GUI only uses the `Engine` API, this move must be mechanical. Do not couple the UI to engine internals.

### 13.3 Security requirements
- The relay accepts only flows present in the flow table whose local address matches the flow's `C_ip`; everything else is closed immediately.
- No remote content in the webview; strict Tauri CSP; minimal Tauri capability set/permissions; no `eval`.
- Secrets only in Credential Manager; redact credentials in logs and error messages.
- No outbound network connections made by AppRoute itself except to configured proxies and the user-triggered health-check URL. No update pings or telemetry (an update mechanism, if added later, must be opt-in and documented).
- Validate all inputs coming from the webview in the Rust command handlers.
- Parsers (proxy URL, SNI, HTTP Host, SOCKS replies) are bounds-checked and fuzz/property tested.

---

## 14. Error handling and robustness

- Use `thiserror` in libraries, `anyhow` at the application edge. Every user-visible error has a stable code and a friendly localized message; technical detail goes to logs (`tracing`, rotating file in `%APPDATA%\AppRoute\logs`).
- Graceful stop order: stop interceptor (no new redirects) → stop accepting new relay connections → close existing relayed connections after a short grace period → drop WinDivert handles.
- Crash safety: nothing persistent is changed on the system at runtime: no routes, no runtime firewall changes, and no registry changes besides autostart. The only exception is the optional static firewall allow-rule managed by the installer (8.10). A restart always begins from a clean state.
- Hang safety: the watchdog (8.9) releases the WinDivert handles if the packet loop stalls.
- Config corruption: keep a `.bak`; on parse failure, offer restore or reset instead of crashing.
- A single bad flow must never take down the engine: isolate per-connection tasks and handle panics at task boundaries.
- Back-pressure: bounded channels between packet threads and event consumers; drop log events (never packets) when overloaded.

---

## 15. Testing and acceptance

### 15.1 Unit / property tests (any OS)
- Proxy URL parsing (valid, invalid, IPv6 hosts, credentials with special characters).
- SOCKS5 and HTTP CONNECT clients against in-process mock servers (auth success/failure, domain/IPv4/IPv6 targets, server replies with extra bytes after handshake).
- Rule engine: exact match, child inheritance, no match, deleted proxy, path normalization, hot reload.
- Flow table: insert/lookup/expire/capacity eviction; both lookup directions.
- SNI and HTTP Host parsers with real captured ClientHello fixtures and malformed/truncated inputs.
- Relay with `MockInterceptor` and a mock SOCKS5 server: end-to-end bytes in both directions, half-close, upstream failure → reset (fail-closed).
- Process tracker (with a mock event source): child inheritance when the parent has already exited, PID reuse, recompute on rule change, broker-launched processes not inherited.
- Loop guard: a process owning a local proxy listener is always `Direct`.
- Packet helpers (pure functions, any OS): RST builder from a SYN (IPv4/IPv6, correct ack/checksums), the 8.4 rewrite functions, and pending-SYN queue deadline/overflow behavior.
- Domain sniffing: skip ports connect without delay; a multi-segment ClientHello is assembled.

### 15.2 Windows integration tests (manual script + CI where possible; admin required)
`scripts/manual-test.ps1` should automate as much as possible:
1. Start a mock SOCKS5 server on `127.0.0.1:19999` that logs every CONNECT request.
2. Copy `C:\Windows\System32\curl.exe` to `curl-proxied.exe` and `curl-direct.exe`.
3. Config: `curl-proxied.exe` → mock proxy; `curl-direct.exe` has no rule.
4. Run `curl-proxied.exe https://example.com` → succeeds (or reaches the mock) and the mock log shows `CONNECT example.com:443` (domain via SNI).
5. Run `curl-direct.exe https://example.com` → **not** present in the mock log.
6. Add a Go test program (tiny `http.Get` binary) as a rule target → proxied (validates runtimes that ignore system proxy).
7. Block rule: the app's connection fails in < 1 s (RST injected, no SYN retries).
8. Hot reload: switch the rule while running; a new request uses the new proxy.
9. Kill AppRoute abruptly → `curl-proxied.exe` works directly again immediately for new connections.
10. Run all of the above with Windows Defender Firewall **enabled** on all profiles.
11. Loop guard: add the mock proxy's own executable as a proxied app → its traffic stays direct and a warning is shown.
12. Orphaned child: a connected app launches a child via `cmd /c start` and then exits → the child is still proxied.
13. Watchdog: trigger the debug stall command → direct networking recovers within ~3 s.
14. IPv6 (M2+): `curl-proxied.exe -6 https://example.com` → redirected through the proxy.
15. Overhead: large direct download with the engine running vs. stopped (throughput, CPU).

### 15.3 Manual checklist (human)
- Antigravity IDE and its language server through a local SOCKS5 (scenario S1).
- Chrome/Edge with and without QUIC; Telegram Desktop; a Python `requests` script; an Electron app.
- Sleep/resume, Wi-Fi ↔ Ethernet switch, VPN installed alongside (document behavior).
- Large downloads: record throughput and CPU with direct vs. proxied flows (e.g., `iperf3`).

### 15.4 Performance guidance (measure and report, do not guess)
- Non-target traffic should add minimal overhead; process packets without allocating on the hot path.
- Target: proxied throughput limited mainly by the upstream proxy, not by the relay; relay CPU reasonable at ≥ 300 Mbit/s on a modern PC.
- Provide a simple benchmark in `pb-cli`.

---

## 16. Milestones and acceptance criteria

### M0 — Spike: prove the redirect (go/no-go) — Windows
Minimal Rust binary, IPv4 only: WinDivert socket-event PID discovery + network redirect (section 8.4) + RST reject + a minimal watchdog + a trivial relay that connects straight to the original destination (no proxy yet) and logs `(pid, exe, dst)`.
**Accept**:
- `curl-proxied.exe https://example.com` is redirected through the relay and completes successfully; `curl-direct.exe` is untouched. It also works for a Go program and a browser.
- It works with Windows Defender Firewall **enabled** on all profiles. If it does not, determine and document the minimal fix (8.10).
- A Block rule makes curl and the Go program fail in < 1 s.
- Process exit restores normal networking; a forced stall of the packet loop is recovered by the watchdog.
- Baseline measurement: throughput and CPU of a large **direct** download with the diverter running vs. stopped (the overhead on non-target traffic), and of a redirected download.

Report any app that breaks. If M0 fails, stop and report with logs and the fallback recommendation (8.7).

### M1 — Core libraries (any OS)
`pb-proxy` (SOCKS5 + HTTP CONNECT + URL parsing + health check), `pb-relay`, `pb-core` (config, rules, flow table, events), `MockInterceptor`, `pb-cli`.
**Accept**: all unit/property tests from 15.1 pass on Linux, macOS and Windows CI.

### M2 — Windows engine
`pb-intercept` Windows implementation integrated with relay + rules; `pb-procinfo` with the process tracker (10.1); loop guard; pending-SYN queue; IPv6 redirect; QUIC policy; domain sniffing; full watchdog; headless `pb-cli run --config config.json`.
**Accept**: scenarios S1 (CLI form) through S8 pass via `scripts/manual-test.ps1`.

After M2 the tool is usable day to day from the CLI. The human should use it this way for a while before M3, to validate the engine on real workloads before investing in the GUI.

### M3 — GUI MVP
Tauri v2 app, app picker with icons, proxy CRUD + URL import + test, React Flow canvas with connectors + list view, start/stop, config persistence, credentials in Credential Manager, elevated manifest, i18n fa/en with RTL.
**Accept**: a new user can complete the flow "add app → add proxy → connect → Start" in under 1 minute without documentation; config survives restart; passwords never appear in `config.json`.

### M4 — Polish
Live connections drawer, health checks with indicators, tray icon, scheduled-task autostart, settings screen, error banners (not elevated / driver failure), installer (Tauri NSIS bundle including `WinDivert.dll` and `WinDivert64.sys`), logging to file, export/import config.
**Accept**: clean install on a fresh Windows 10 and Windows 11 VM; uninstall leaves nothing behind except user config/logs (and offers to remove them).

### M5 — Hardening
Privilege split (service + named pipe), fuzzing of parsers, performance pass, code signing instructions, `docs/ARCHITECTURE.md` and `docs/THIRD_PARTY.md` complete.
**Accept**: UI runs non-elevated while the engine runs in the service; fuzzers run for a defined time budget without crashes.

### Later (stretch, in rough priority)
1. Installed-apps scanner. 2. Proxy chains (`via`). 3. Failover/load-balancing groups. 4. UDP via SOCKS5 UDP ASSOCIATE. 5. Fake-IP DNS for per-app DNS-leak prevention. 6. Linux and macOS interceptors (8.8). 7. Per-app "fail open" option. 8. Import of proxy lists / subscription URLs (opt-in network access).

---

## 17. Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| Reflect-style redirect is subtle (checksums, interface index, loops, collisions) | M0 fails or flaky flows | Do M0 first; follow WinDivert docs + `streamdump`; add synthetic per-flow source port if collisions appear; fallback 8.7 |
| Antivirus flags WinDivert-based tools | Install friction | Ship the official signed driver unmodified; document exclusions; sign our own binaries; avoid packing/obfuscation |
| Anti-cheat software conflicts with packet-diverting drivers | Game bans/crashes | Warn in docs; recommend not routing protected games; never target them by default |
| Windows updates / HVCI settings affect driver loading | Engine fails to start | Clear error messages with remediation; keep WinDivert updated |
| SNI missing (ECH, raw IP) | Domain forwarding unavailable | Automatic IP fallback; document |
| Packet-level capture of all outbound TCP adds overhead | CPU on heavy direct traffic | Fast-path unmatched packets, avoid allocations, multi-threaded batch receive; measure; consider narrower filters later |
| UDP/DNS not covered | Partial leaks | Document clearly in UI/README; QUIC/IPv6 policies; fake-IP DNS as stretch |
| Elevated GUI increases attack surface | Security | Strict CSP, minimal Tauri permissions, privilege split in M5 |
| Packet loop hangs (bug, deadlock, slow path) | Whole machine loses TCP, not just proxied apps | Watchdog (8.9), bounded WinDivert queues, no blocking calls on the hot path |
| Firewall treats redirected SYNs as inbound | Redirect silently fails or prompts | Test in M0 (8.10); static program-scoped allow rule via installer; detection + warning |
| Routing loop with a local proxy client | Connections hang, CPU spike | Loop guard in rule 1 (section 7), scenario S6 |
| Parent exits before child connects | Child processes not proxied | Process tracker decides inheritance at creation time (10.1) |
| Broker-launched processes (COM, UWP, services) | Not treated as children | Document; the user can add those executables explicitly |

---

## 18. Coding conventions

- Small modules, explicit error types, no `unwrap()` in non-test code (use `expect` only for proven invariants with a message).
- Public APIs documented with rustdoc; non-obvious algorithms (especially section 8.4) explained in comments with links to the relevant docs.
- Structured logging with `tracing` (levels: error/warn/info/debug/trace); never log secrets.
- UI: strict TypeScript, no `any`, components small and presentational; side effects only in a thin API layer; all text through i18n.
- Commit in small steps with descriptive messages; update `docs/DECISIONS.md` for every non-trivial choice.

---

## 19. Definition of done for v1.0

- All scenarios S1–S8 pass on Windows 10 and 11 (x64).
- The GUI flow (add app → add proxy → draw line → Start) is smooth and understandable; Persian RTL and English both polished.
- No TUN, no system proxy changes, no routing changes, no runtime firewall changes; closing the app (or a crash/hang) leaves the system clean.
- No secrets in plaintext on disk; no telemetry.
- Installer works; README explains build, run, limitations (UDP/DNS), and risks (antivirus, anti-cheat).
- CI green; tests and fuzzers described above exist and pass.

---

## 20. Open questions for the human (ask once, early; otherwise keep the defaults)

1. Final product name and logo. *(Resolved: **Easy-Proxy**)*
2. Project license (MIT/Apache-2.0 are compatible with dynamically linking WinDivert's LGPL build; confirm after reading its license text).
3. Is Windows ARM64 required? (Check current WinDivert support before promising it.)
4. Timeline/priority for Linux and macOS support.
5. Should "domain forwarding via SNI" be on by default? (This document assumes yes.)
6. Should the UI default language follow the system or be Persian?
7. If M0 shows it is needed, is it acceptable for the installer to add one static Windows Firewall allow-rule for AppRoute (8.10)?
