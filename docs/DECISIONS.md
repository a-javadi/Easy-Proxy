# Technical Decisions Log (`DECISIONS.md`)

This file records technical decisions made during AppRoute development, along with context and rationale.

---

## D001 — Dynamically load `WinDivert.dll` via `libloading` instead of `windivert-sys`

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** Write a minimal, isolated FFI wrapper (`windivert_ffi.rs`) that dynamically loads `WinDivert.dll` at runtime via `libloading`, matching the official WinDivert 2.2.2 `windivert.h` ABI.
- **Alternatives considered:** Using the `windivert` / `windivert-sys` crates.
- **Rationale:**
  1. **Licensing (LGPLv3):** Dynamic loading of the official unmodified `WinDivert.dll` + `WinDivert64.sys` keeps LGPLv3 compliance clean and unambiguous without static linking.
  2. **Build simplicity:** Eliminates C toolchain / `WINDIVERT_PATH` / `.lib` build-time dependencies. `cargo build` and `cargo test` work cleanly without native C compilation.
  3. **Better UX on missing DLL:** If `WinDivert.dll` is missing or blocked by antivirus, AppRoute starts cleanly and reports a friendly localized error instead of failing with a Windows loader popup before `main()` runs.
  4. **Exact control:** Direct access to `WinDivertRecvEx`, `WinDivertSendEx`, `WinDivertShutdown`, and `WinDivertSetParam` with compile-time layout assertions (`size_of::<WinDivertAddress>() == 80`).

## D002 — Pure-Rust IPv4/TCP packet parsing, rewriting, and RST synthesis

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** Parse and rewrite IPv4/TCP headers and synthesize `RST|ACK` packets in pure safe Rust (`packet.rs`), with full RFC 1071 checksum support, and still invoke `WinDivertHelperCalcChecksums` before re-injection on Windows.
- **Rationale:** Keeps `unsafe` isolated strictly to FFI calls, eliminates raw pointer casting on packet buffers, avoids per-packet allocations on the hot path, and allows comprehensive unit tests to run on any OS.

## D003 — Key SOCKET-layer PID map by `(local_port, remote_ip, remote_port, proto)`

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** Index the short-lived PID cache populated from `WINDIVERT_LAYER_SOCKET` (`CONNECT` events) by `(local_port, remote_ip, remote_port, proto)` rather than requiring `local_addr` to match the packet's `src_ip`.
- **Rationale:** At ALE connect authorization time, unbound sockets may report `0.0.0.0` (or `::`) as `LocalAddr` before source-IP route selection, whereas `LocalPort`, `RemoteAddr`, `RemotePort`, and `Protocol` are already populated. Meanwhile, the flow table (`by_relay_peer`) keys by `(client_ip, dst_ip, client_port)` so the relay still strictly verifies that accepted sockets match the exact local interface address `C_ip`.

## D004 — Non-blocking pending-SYN queue + separate timer/fallback thread

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** When a TCP SYN arrives on the `NETWORK` handle before its `SOCKET` `CONNECT` event has been processed, park the packet in a bounded `PendingSynQueue` (512 max, 50 ms deadline) instead of sleeping inside the packet worker thread. A lightweight timer thread resolves timed-out entries via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and injects them.
- **Rationale:** Prevents a single unknown SYN from stalling the packet worker and delaying unrelated direct traffic across the machine.

## D005 — M0 Go/No-Go Results: Firewall Allow Rule & Windows TCP RST Retry Behavior

- **Date:** 2026-12-12
- **Milestone:** M0 (GO)
- **Empirical Findings (Windows 11 x64, Defender Firewall enabled on Domain/Private/Public):**
  1. **Windows Defender Firewall blocks reflected inbound SYNs by default:** Without a firewall rule, `pb-spike` redirected SYNs as inbound packets to its local relay listener, and Windows Defender silently dropped them (immediately detected by our 3-second firewall-suspect heuristic). Adding **one static, program-scoped inbound TCP allow rule** (`New-NetFirewallRule -Direction Inbound -Action Allow -Protocol TCP -Program <exe> -Profile Any`) resolved it completely; both `curl-proxied.exe` (HTTPS) and `raw-http-proxied.exe` (raw TCP) passed 100% while Firewall stayed enabled on all profiles.
     - **Decision:** The installer (M4) will create one static program-scoped inbound TCP allow rule for AppRoute and the uninstaller will remove it (Section 8.10). Relay security remains enforced by the `FlowTable` check (`local_ip + peer_ip + peer_port`).
  2. **TCP RST rejection takes ~2.3 s on Windows (vs ~21 s without RST):** Injecting an inbound `RST|ACK` causes Windows Winsock to return `WSAECONNREFUSED (10061)` after 4 automatic SYN retries (~550 ms apart, ~2.3 s total). Because WinDivert's `SOCKET` layer does not support per-event allow/block decisions in user mode (`WinDivertSend` is unsupported on `SOCKET`), `NETWORK`-layer `RST|ACK` injection remains the right mechanism for dynamic per-process `Block`.
  3. **Performance baseline (10 MB HTTPS download):**
     - Stopped (baseline): `20.86 Mbit/s` (4097 ms)
     - Direct with diverter running: `23.51 Mbit/s` (3416 ms), `pb-spike` CPU delta `0.266 s`
     - Redirected through relay: `21.02 Mbit/s` (3833 ms), `pb-spike` CPU delta `0.609 s`
  4. **Recovery & Watchdog:** Process exit immediately restored normal networking; simulated worker stall triggered `WATCHDOG FIRED`, shut down WinDivert handles, and restored direct networking automatically.
  5. **Driver file lock:** Once loaded, Windows kernel locks `WinDivert64.sys` in place; test scripts and updaters must not attempt to overwrite an already-loaded identical `.sys` file while the WinDivert service is loaded.

## D006 — Fast Single-PID Resolution via `NtQueryInformationProcess` & Negative Caching

- **Date:** 2026-12-12
- **Milestone:** M2
- **Decision:** Resolve brand-new PIDs on demand using a single `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` + `GetProcessTimes` + `NtQueryInformationProcess(ProcessBasicInformation)` call (instead of `CreateToolhelp32Snapshot`), cache inaccessible/protected PIDs in `ProcessTracker`, and defer `GetFileVersionInfoW` display-name extraction strictly to the GUI's `list_grouped_processes()`.
- **Rationale:**
  1. Calling `CreateToolhelp32Snapshot` inside the WinDivert `SOCKET` event loop for protected/inaccessible background processes (Defender, System, VPN services) took ~5–15 ms per event and choked the `SOCKET` / pending-SYN queues under background traffic.
  2. `NtQueryInformationProcess(ProcessBasicInformation)` retrieves `InheritedFromUniqueProcessId` from the already-opened handle in microseconds, and caching inaccessible PIDs ensures protected processes are never re-queried and never parked on the hot path.
  3. Always resolve new PIDs *before* publishing `(local_port, remote_ip, remote_port)` into `pid_map` so the `NETWORK` worker never evaluates `RuleEngine::decide()` while `ProcessTracker` is still missing the PID.

## D007 — Preserve Original Client `(IfIdx, SubIfIdx)` for Reflected `Relay -> App` Packets

- **Date:** 2026-12-12
- **Milestone:** M2
- **Decision:** Store the client SYN's `(IfIdx, SubIfIdx)` per `flow.id` inside `pb-intercept`'s Windows layer and stamp it onto every reflected `Relay -> App` packet before inbound re-injection.
- **Rationale:** On multi-homed Windows machines or when a TUN VPN (`sing-tun` / Hiddify) installs a `0.0.0.0/0` route with equal metric (`0`) alongside Wi-Fi/Ethernet, Windows routing can emit the relay's outbound `SYN-ACK` on a different interface index than the one owning `C_ip`. Re-injecting that inbound packet with the wrong `IfIdx` triggers silent drops under Windows' Strong Host Model. Preserving the client SYN's `(IfIdx, SubIfIdx)` guarantees reflected packets always enter on the interface owning `C_ip`, without leaking OS-specific interface indices into `pb-core`.
- **Verification (M2):** Executed `scripts/manual-test.ps1` elevated on Windows 11 x64 with Defender Firewall enabled on Domain/Private/Public — all 11/11 checks across Scenarios S1–S8 passed (SOCKS5 + TLS SNI, non-proxy-aware raw HTTP Host sniff, unmatched direct bypass, orphaned child inheritance, local proxy loop guard S6, multi-proxy HTTP CONNECT + Direct S2, Block RST fast-fail S7, dead proxy fail-closed S4, live hot-reload S3, abrupt kill recovery S5, and watchdog stall recovery S8).

## D008 — M3 Tauri v2 Manifest Strategy, Credential Manager, and Zero-Remote-Asset UI

- **Date:** 2026-12-13
- **Milestone:** M3
- **Decision:**
  1. Embed `approute.exe.manifest` (`requestedExecutionLevel level="requireAdministrator"`) automatically via `tauri-build` on `release` builds (and when `APPROUTE_REQUIRE_ADMIN=1`), while keeping `debug` / `cargo test` runnable non-elevated with runtime `is_elevated()` detection + blocking "Restart as Administrator" UAC banner.
  2. Store proxy passwords exclusively in Windows Credential Manager (`keyring` crate, service `"AppRoute"`, key `"proxy:<uuid>"`), keeping `config.json` strictly password-free.
  3. Bundle Vazirmatn (`@fontsource/vazirmatn`) and Inter (`@fontsource/inter`) locally in Vite so the Tauri CSP (`default-src 'self'; img-src 'self' data:; font-src 'self' data:`) makes zero external network requests.
  4. Use `npm` for `app/ui` (matching the system toolchain cleanly without extra global installs), enforcing `tsc --noEmit` (`strict: true`, no `any`) and `eslint` flat config.
- **Rationale:** Keeps `cargo test --workspace` working non-elevated in CI and local development while guaranteeing release executables prompt for Administrator elevation automatically via Windows manifest, and satisfies Section 13.3 (zero remote webview content, strict CSP, no plaintext secrets).

## D009 — Final Product Branding: `Easy-Proxy`

- **Date:** 2026-12-14
- **Milestone:** M4
- **Decision:** Rename the user-facing and OS-facing product name from working title `AppRoute` to `Easy-Proxy` (`mainBinaryName: "Easy-Proxy"`, `identifier: "dev.easyproxy.desktop"`, `%APPDATA%\Easy-Proxy\`, tray/autostart task `"Easy-Proxy"`, firewall rule `"Easy-Proxy Local Relay"`, Credential Manager service `"Easy-Proxy"` with read/cleanup fallback for legacy `"AppRoute"` entries and one-time config migration).
- **Rationale:** Matches Section 20 #1 product naming decision requested by the user while keeping internal workspace crate names (`pb-*`) stable.

## D010 — Global Default Mode (`settings.default_target`)

- **Date:** 2026-12-14
- **Milestone:** M5
- **Decision:** Generalize `Settings.default_target` (`Direct` by default, or `Proxy(Uuid)` / `Block`) in `RuleEngine::decide` so unmatched processes and unknown PIDs follow `settings.default_target`, while explicit per-app rules (including explicit `Target::Direct`), per-parent child rules, mandatory loop-guard checks, and LAN/CIDR bypasses take precedence.
- **Rationale:** Allows users to run Easy-Proxy in either opt-in mode (`Direct` default) or global proxy / strict allow-list mode (`Proxy(id)` / `Block` default) with one click, without introducing a TUN adapter or breaking local proxy loop protection. When `default_target` points to a missing proxy under `fail_closed`, `warned_missing_default` emits at most one warning per `apply_config` to avoid event storms.

## D011 — Per-Parent Child Rules (`AppEntry.child_rules`) & Bounded Recent Tree

- **Date:** 2026-12-14
- **Milestone:** M5
- **Decision:** Add `AppEntry.child_rules: Vec<ChildRule>` supporting full normalized paths and basename patterns (`"python.exe"`, `"ssh.exe"`), evaluated under a parent app with `include_children = true` while preserving strict precedence for top-level `AppEntry` rules; maintain a bounded recent-exited child cache (`MAX_RECENT_CHILDREN_PER_APP = 64`) in `ProcessTracker` for `child_tree_snapshot`.
- **Rationale:** Tools like IDEs spawn shared runtimes (`python.exe`, `node.exe`, `ssh.exe`) whose routing needs differ depending on which parent launched them. Storing overrides per parent app keeps unrelated standalone invocations untouched, propagates overrides to grandchildren, and lets short-lived CLI children remain visible and configurable in the UI tree after exit without unbounded memory growth.

## D012 — M5 Privilege Split (`EasyProxyService` & In-Memory `ServiceCredentials`)

- **Date:** 2026-12-14
- **Milestone:** M5
- **Decision:** Split Easy-Proxy into a non-elevated `asInvoker` Tauri desktop UI (`Easy-Proxy.exe`) and an elevated daemon (`easy-proxy-service.exe`, supporting Windows SCM `--service`, elevated `--helper`, and `--standalone`), communicating over a DACL-hardened line-delimited JSON-RPC v1 Named Pipe (`\\.\pipe\EasyProxyService` or `\\.\pipe\EasyProxyHelper-<pid>`, `reject_remote_clients`, `first_pipe_instance`, `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<USER_SID>)` with `IU` fallback). Keep `%APPDATA%\Easy-Proxy\config\config.json` and Windows Credential Manager (`keyring`) strictly in the user session while the service holds passwords only in memory inside `ServiceCredentials` (`DashMap<String, Zeroizing<String>>` scrubbed via `zeroize` on overwrite/removal/drop).
- **Rationale:** Windows Credential Manager entries are scoped to the user profile (inaccessible from `LocalSystem` services), and running the WebView2 UI elevated widens attack surface and forces UAC prompts on launch/autostart. Syncing credentials transiently over a user-SID-restricted Named Pipe keeps secrets out of service disk storage while enabling zero-UAC launches and standard-user desktop autostart.

## D013 — In-Repo `pb-cli fuzz` Alongside Standalone `fuzz/` (`libfuzzer-sys`)

- **Date:** 2026-12-14
- **Milestone:** M5
- **Decision:** Pair a standalone `fuzz/` `cargo-fuzz` (`libfuzzer-sys = "0.4"`) workspace targeting Linux/macOS/WSL2 nightly with a native deterministic mutation fuzzer subcommand (`pb-cli fuzz --seconds <u64> --seed <u64>`) and expanded `proptest` suites covering all five untrusted-input parser families (`parse_proxy_url`, TLS SNI, HTTP `Host`, SOCKS5/HTTP CONNECT replies, and IPv4/IPv6 TCP/UDP packet parsing & RST synthesis).
- **Rationale:** `libFuzzer` is unavailable on MSVC Windows toolchains, which are Easy-Proxy's primary build and CI target. Keeping `fuzz/` decoupled preserves clean workspace builds while `pb-cli fuzz` enables fast, reproducible, time-bounded fuzzing directly on Windows and CI.




