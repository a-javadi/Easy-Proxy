# Easy-Proxy — Per-Application Proxy Router

> Per-application outbound TCP proxy router for Windows 10/11 (x64) built in Rust.
> **No TUN / virtual adapter. No system-wide proxy. No routing-table changes.**

---

## Status & Milestones

- **Milestone M0 (Go/No-Go Spike):** Verified on Windows 11 x64 with Defender Firewall enabled.
- **Milestone M1 (Core Libraries):** Complete (`pb-core`, `pb-proxy`, `pb-relay`, `pb-intercept`, `pb-cli`).
- **Milestone M2 (Windows Engine):** Complete and verified 11/11 across Scenarios S1–S8 (`pb-procinfo` with ETW process tracker & loop guard, dual-stack IPv4/IPv6 WinDivert interceptor, QUIC/UDP-443 blocking, watchdog, `pb-cli run --config` with live hot-reload).
- **Milestone M3 (GUI MVP):** Complete (`app/src-tauri` Tauri v2 + `app/ui` React + React Flow v12 + List View + Windows Credential Manager + extracted app icons + Persian RTL / English i18n with bundled Inter & Vazirmatn fonts).
- **Milestone M4 (Polish & Installer):** Live connections drawer, periodic proxy health checks, system tray icon, Task Scheduler autostart, rotating file logging, password-free config export/import, actionable error banners, and Windows NSIS installer packaging (`scripts/build-installer.ps1`, [docs/INSTALLER.md](docs/INSTALLER.md)).
- **Milestone M5 (Privilege Split, Child Rules, Global Default & Hardening):**
  - **Privilege Split (`pb-service` / `easy-proxy-service.exe`):** Non-elevated `asInvoker` Tauri UI (`Easy-Proxy.exe`) talking over a DACL-hardened JSON-RPC v1 Named Pipe (`\\.\pipe\EasyProxyService` / `\\.\pipe\EasyProxyHelper-<pid>`) to an elevated Windows Service (`EasyProxyService`) or on-demand `--helper` holding zeroized in-memory `ServiceCredentials`, `Engine`, and `WinDivertInterceptor`.
  - **Global Default Mode (`settings.default_target`):** Route unmatched apps `Direct` (default), through a chosen `Proxy` (with per-app `Direct`/`Block`/alternate `Proxy` exceptions), or `Block` (strict allow-list), while preserving mandatory loop-guard and LAN/CIDR bypasses.
  - **Child Process Tree & Per-Parent Overrides (`ChildRule`):** Multi-level live + bounded recent-exited child process tree (`64` recent entries per app) with per-parent full-path or basename overrides (`python.exe`, `ssh.exe`, etc.), grandchild inheritance, and strict top-level `AppEntry` precedence.
  - **Parser Fuzzing & Zero-Alloc Hot Path:** Standalone `fuzz/` workspace (`libfuzzer-sys`), native `pb-cli fuzz` mutation fuzzer, zero-allocation `ProcessTracker::lookup_match` on `RuleEngine::decide`, and 3-tier `pb-cli bench`.

---

## Architecture & Feature Highlights

- **Privilege Separation & Secret Hygiene:** `Easy-Proxy.exe` runs unprivileged in the user session and owns `%APPDATA%\Easy-Proxy\config\config.json` plus Windows Credential Manager (`keyring` service `"Easy-Proxy"`). `easy-proxy-service.exe` never persists passwords to disk; IPC snapshots populate `ServiceCredentials` (`DashMap<String, Zeroizing<String>>` scrubbed via `zeroize` on overwrite, removal, or drop) over Named Pipes restricted by `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, and SDDL DACLs (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<USER_SID>)`).
- **Global Default Routing:** Set `settings.default_target` to `Direct`, `Block`, or `Proxy(id)` in Settings/CLI. Loopback, link-local, RFC 1918 / CGNAT / ULA LAN ranges (unless `proxy_lan` is enabled), `bypass_cidrs`, Easy-Proxy's own PID, and local proxy listener PIDs always remain `Direct`.
- **Child Process Tree & Per-Parent Overrides:** Enable `include_children` on an app to inherit its target to spawned descendants even after the launcher exits, inspect live and recent-exited children per parent app, and attach `ChildRule` overrides without affecting standalone runs of the same binary elsewhere.
- **Privacy & Traffic Scope (UDP / DNS Notice):** Easy-Proxy contains **zero telemetry**, loads **no remote webview assets** (strict CSP `default-src 'self'`), and never decrypts TLS. In v1, outbound **TCP (IPv4 & IPv6)** is routed per process, with optional read-only TLS SNI / HTTP `Host` domain forwarding (`domain_mode = Auto`); **QUIC (UDP/443)** is blocked for proxied/blocked apps when `block_quic_for_proxied` is enabled so browsers fall back to TCP. Other UDP traffic and Windows system-resolver DNS queries pass through unchanged.

---

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, crate dependency graph, M5 privilege split & Named Pipe RPC, `RuleEngine`, child tree, zero-alloc hot path, fuzzing |
| [docs/INSTALLER.md](docs/INSTALLER.md) | NSIS per-machine installer, `EasyProxyService`, `AllowedUserSid`, firewall rule, silent install/uninstall flags |
| [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) | Authenticode signing order, `signtool.exe` commands, Tauri v2 `bundle.windows` config, WinDivert driver signature preservation |
| [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) | Complete attribution and license audit (WinDivert 2.2.2, Tauri/WebView2, NSIS, frontend packages & OFL fonts, Rust crates) |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture Decision Records (`D001`–`D013`) |
| [fuzz/README.md](fuzz/README.md) | Standalone `cargo fuzz` (`libfuzzer-sys`) targets and native `pb-cli fuzz` usage |

---

## Windows Installer (NSIS)

To package Easy-Proxy into a per-machine Windows installer (`Easy-Proxy_<version>_x64-setup.exe`) using Tauri v2 + NSIS:

1. Extract official signed WinDivert 2.2.2 to `third_party\windivert\WinDivert-2.2.2-A\` (see [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)).
2. Run the build script from PowerShell:

```powershell
# Validate config, NSIS hooks, WinDivert staging, and cargo checks without building the setup .exe
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1 -DryRun

# Build frontend, easy-proxy-service.exe, Easy-Proxy.exe, and NSIS installer
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1
```

The installer installs `Easy-Proxy.exe` (non-elevated `asInvoker`), `easy-proxy-service.exe`, official unmodified signed `WinDivert.dll` + `WinDivert64.sys`, and `WinDivert-LICENSE.txt` into `C:\Program Files\Easy-Proxy\`. It records `HKLM\Software\Easy-Proxy\AllowedUserSid`, registers and starts the `EasyProxyService` Windows Service, and creates one static program-scoped Windows Defender Firewall inbound TCP allow rule (`"Easy-Proxy Local Relay"`) for `easy-proxy-service.exe`. See [docs/INSTALLER.md](docs/INSTALLER.md) and [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) for full details.

---

## Quick Start (Desktop GUI — Development Build)

```powershell
# 1. Build frontend assets
cd app\ui
npm install
npm run build
cd ..\..

# 2. Build the privileged service and desktop UI
cargo build --release -p pb-service --bin easy-proxy-service
cargo build --release -p approute-app

# 3. Ensure WinDivert.dll and WinDivert64.sys are in target\release\
#    next to easy-proxy-service.exe (staged automatically by scripts\manual-test.ps1 or build-installer.ps1)

# 4. Launch the UI (non-elevated; connects to EasyProxyService or spawns elevated --helper via UAC on demand)
.\target\release\approute-app.exe
```

> **Executable naming:** Direct `cargo build --release -p approute-app` outputs `target\release\approute-app.exe`, whereas Tauri bundling (`.\scripts\build-installer.ps1`) applies `mainBinaryName: "Easy-Proxy"` from [app/src-tauri/tauri.conf.json](app/src-tauri/tauri.conf.json) to produce `Easy-Proxy.exe` alongside `easy-proxy-service.exe` and `Easy-Proxy_<version>_x64-setup.exe`.

Configuration is saved atomically to `%APPDATA%\Easy-Proxy\config\config.json` (with `.bak` recovery). Proxy passwords are stored **only** in Windows Credential Manager and never written to `config.json`.

---

## Quick Start (Headless CLI & Privileged Service)

1. Copy [config.example.json](config.example.json) to `config.json` and edit your proxy and app paths.
2. Place official WinDivert 2.2.2 `WinDivert.dll` and `WinDivert64.sys` next to `pb-cli.exe` / `easy-proxy-service.exe` (see [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)).
3. Run from an **Administrator** terminal:

```powershell
# Optional: verify your config first
.\target\release\pb-cli.exe validate-config .\config.json

# List running executables
.\target\release\pb-cli.exe list-processes

# Test a proxy URL
.\target\release\pb-cli.exe test-proxy socks5://127.0.0.1:10808

# Start the engine headlessly (edit config.json anytime for live hot-reload)
.\target\release\pb-cli.exe run --config .\config.json

# Or run the Named Pipe RPC service in foreground standalone mode
.\target\release\easy-proxy-service.exe --standalone --config .\config.json
```

> **Windows Defender Firewall note:** Redirected connections enter the local relay as inbound packets. When Windows Defender Firewall is enabled, add one static inbound TCP allow rule (`"Easy-Proxy Local Relay"`) for `easy-proxy-service.exe` / `pb-cli.exe` (handled automatically by the NSIS installer, via Settings/service RPC, and temporarily by `scripts/manual-test.ps1`). Easy-Proxy's relay still strictly rejects any connection not present in its active `FlowTable`.

---

## Building, Fuzzing & Benchmarking

```powershell
# Format, lint, and cross-platform unit/property/integration tests (no admin required)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Native Windows/CI deterministic mutation fuzzer across all 5 parser families (no admin required)
cargo run --release -p pb-cli -- fuzz --seconds 5 --seed 0x00C0FFEE

# 3-tier benchmark: RuleEngine decisions, pure-Rust packet rewrites, and Relay + SOCKS5 throughput
cargo run --release -p pb-cli -- bench --megabytes 32

# Full Windows M2 integration test suite (Scenarios S1-S8; run as Administrator)
powershell -ExecutionPolicy Bypass -File .\scripts\manual-test.ps1
```

On Linux / macOS / WSL2 with Rust nightly and `cargo-fuzz`, run the 4 `libfuzzer-sys` targets under `fuzz/` (see [fuzz/README.md](fuzz/README.md)):

```bash
cargo +nightly fuzz run fuzz_proxy_url -- -max_total_time=60
cargo +nightly fuzz run fuzz_sni_http -- -max_total_time=60
cargo +nightly fuzz run fuzz_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_proxy_replies -- -max_total_time=60
```

### Measured Baseline (`pb-cli fuzz` & `pb-cli bench`, M5 Wave 2A)

- **`pb-cli fuzz --seconds 5`:** `2,804,248` total iterations across 5 parsers (`parse_proxy_url` ~91k/s, `parse_tls_sni` ~942k/s, `parse_http_host` ~412k/s, `socks5_http_replies` ~141k/s, `packet_and_rst` ~1.21M/s), `0` panics, `0` invariant errors.
- **`pb-cli bench --megabytes 32`:**
  - `RuleEngine`: `matched_proxy` `5.90 M decisions/s` (`169.5 ns/decision`), `overridden_child` `6.23 M decisions/s` (`160.6 ns/decision`), `unmatched_direct` `10.12 M decisions/s` (`98.8 ns/decision`).
  - Packet parse + rewrite: `ipv4_client_to_relay` `49.46 M pkts/s` (`20.2 ns/pkt`), `ipv4_relay_to_client` `57.61 M pkts/s` (`17.4 ns/pkt`), `ipv6_client_to_relay` `69.22 M pkts/s` (`14.4 ns/pkt`), `ipv6_relay_to_client` `68.25 M pkts/s` (`14.7 ns/pkt`).
  - End-to-end Relay + SOCKS5 streaming: `32 MiB` in `0.439 s` (`611.3 Mbit/s`).

---

## Known Limitations & Risks (v1)

- **Administrator privileges:** Loading the signed WinDivert kernel driver requires elevation—either via the installed `EasyProxyService` Windows Service (zero UAC prompts for the standard user UI) or via the on-demand elevated `easy-proxy-service.exe --helper` prompt.
- **Antivirus / Anti-cheat:** Some antivirus products flag WinDivert-based tools, and kernel anti-cheat systems may conflict with packet-diverting drivers. Avoid targeting anti-cheat-protected games.
- **UDP / DNS:** v1 proxies TCP (IPv4 & IPv6) and blocks QUIC (UDP/443) for proxied apps so browsers fall back to TCP. Other UDP traffic and system-resolver DNS queries pass through unchanged; domain leaks are mitigated at connection time via read-only TLS SNI / HTTP `Host` forwarding.
- **Broker-launched processes:** Processes started through Windows brokers (COM/`svchost`, UWP activation, Windows services, Explorer "Open with") are not OS children of the originating app and must be added explicitly if you want them routed.
- **VPNs installed alongside (TUN mode):** Easy-Proxy is designed to replace system-wide TUN VPNs or route selected apps into a local proxy inbound (e.g., Hiddify/Xray/v2ray in **Proxy / System Proxy** mode, not TUN mode). Running a system-wide TUN VPN simultaneously may hijack or drop outbound traffic at the virtual adapter level.
- **Stopping the engine:** Stopping the engine or closing Easy-Proxy (in `--helper` mode) immediately restores direct networking for new connections; active proxied connections are reset.
