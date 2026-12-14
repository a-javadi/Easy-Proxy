# Easy-Proxy — Per-Application Proxy Router

> Per-application outbound TCP proxy router for Windows 10/11 (x64) built in Rust.
> **No TUN / virtual adapter. No system-wide proxy. No routing-table changes.**

---

## Status

- **Milestone M0 (Go/No-Go Spike):** Verified on Windows 11 x64 with Defender Firewall enabled.
- **Milestone M1 (Core Libraries):** Complete (`pb-core`, `pb-proxy`, `pb-relay`, `pb-intercept`, `pb-cli`).
- **Milestone M2 (Windows Engine):** Complete and verified 11/11 across Scenarios S1–S8 (`pb-procinfo` with ETW process tracker & loop guard, dual-stack IPv4/IPv6 WinDivert interceptor, QUIC/UDP-443 blocking, watchdog, `pb-cli run --config` with live hot-reload).
- **Milestone M3 (GUI MVP):** Complete (`app/src-tauri` Tauri v2 + `app/ui` React + React Flow v12 + List View + Windows Credential Manager + extracted app icons + Persian RTL / English i18n with bundled Vazirmatn font + elevated Windows manifest).
- **Milestone M4 (Polish & Installer):** Live connections drawer, periodic proxy health checks, system tray icon, Task Scheduler autostart, rotating file logging, password-free config export/import, actionable error banners, and Windows NSIS installer packaging (`scripts/build-installer.ps1`, [docs/INSTALLER.md](docs/INSTALLER.md)).

---

## Windows Installer (NSIS)

To package Easy-Proxy into a per-machine Windows installer (`Easy-Proxy_<version>_x64-setup.exe`) using Tauri v2 + NSIS:

1. Extract official signed WinDivert 2.2.2 to `third_party\windivert\WinDivert-2.2.2-A\` (see [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)).
2. Run the build script from PowerShell:

```powershell
# Validate config, NSIS hooks, and WinDivert staging without building the full setup .exe
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1 -DryRun

# Build frontend, Easy-Proxy.exe, and NSIS installer (target\release\bundle\nsis\Easy-Proxy_0.1.0_x64-setup.exe)
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1
```

The installer installs `Easy-Proxy.exe`, signed unmodified `WinDivert.dll` + `WinDivert64.sys`, and `WinDivert-LICENSE.txt` into `C:\Program Files\Easy-Proxy\`, and creates one static program-scoped Windows Defender Firewall inbound TCP allow rule (`"Easy-Proxy Local Relay"`). Uninstallation stops `Easy-Proxy.exe` and the `WinDivert` driver service cleanly, removes the firewall rule and `"Easy-Proxy"` Scheduled Task, and preserves `%APPDATA%\Easy-Proxy\` (user configuration and logs) unless you opt in to delete them. See [docs/INSTALLER.md](docs/INSTALLER.md) for full details, silent flags, and antivirus/code-signing notes.

---

## Quick Start (Desktop GUI — Development Build)

```powershell
# 1. Build frontend assets
cd app\ui
npm install
npm run build
cd ..\..

# 2. Build elevated release executable (embeds requireAdministrator manifest; outputs approute-app.exe)
cargo build --release -p approute-app

# 3. Ensure WinDivert.dll and WinDivert64.sys are in target\release\
#    (already staged if you ran scripts\manual-test.ps1)

# 4. Launch Easy-Proxy (prompts UAC automatically)
.\target\release\approute-app.exe
```

> **Executable naming:** Direct `cargo build --release -p approute-app` outputs `target\release\approute-app.exe`, whereas Tauri bundling (`.\scripts\build-installer.ps1`) applies `mainBinaryName: "Easy-Proxy"` from [app/src-tauri/tauri.conf.json](app/src-tauri/tauri.conf.json) to produce `Easy-Proxy.exe` and `Easy-Proxy_<version>_x64-setup.exe`.

Configuration is saved atomically to `%APPDATA%\Easy-Proxy\config\config.json` (with `.bak` recovery). Proxy passwords are stored **only** in Windows Credential Manager and never written to `config.json`.

---

## Quick Start (Headless CLI)

1. Copy [config.example.json](config.example.json) to `config.json` and edit your proxy and app paths.
2. Place official WinDivert 2.2.2 `WinDivert.dll` and `WinDivert64.sys` next to `pb-cli.exe` (see [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)).
3. Run from an **Administrator** terminal:

```powershell
# Optional: verify your config first
.\target\release\pb-cli.exe validate-config .\config.json

# List running executables
.\target\release\pb-cli.exe list-processes

# Test a proxy URL
.\target\release\pb-cli.exe test-proxy socks5://127.0.0.1:10808

# Start the engine (edit config.json anytime for live hot-reload)
.\target\release\pb-cli.exe run --config .\config.json
```

> **Windows Defender Firewall note:** Redirected connections enter Easy-Proxy's local relay as inbound packets. When Windows Defender Firewall is enabled, add one static inbound TCP allow rule (`"Easy-Proxy Local Relay"`) for `pb-cli.exe` / `Easy-Proxy.exe` (handled automatically by the NSIS installer, via Settings/banner inside Easy-Proxy, and temporarily by `scripts/manual-test.ps1`). Easy-Proxy's relay still strictly rejects any connection not present in its active `FlowTable`.

---

## Building & Testing

```powershell
# Format, lint, and cross-platform unit/property/integration tests (no admin required)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Local relay + SOCKS5 throughput benchmark (no admin required)
cargo run --release -p pb-cli -- bench --megabytes 64

# Full Windows M2 integration test suite (Scenarios S1-S8; run as Administrator)
powershell -ExecutionPolicy Bypass -File .\scripts\manual-test.ps1
```

---

## Known Limitations & Risks (v1)

- **Administrator privileges:** Loading the signed WinDivert kernel driver requires elevation.
- **Antivirus / Anti-cheat:** Some antivirus products flag WinDivert-based tools, and kernel anti-cheat systems may conflict with packet-diverting drivers. Avoid targeting anti-cheat-protected games.
- **UDP / DNS:** v1 proxies TCP (IPv4 & IPv6) and blocks QUIC (UDP/443) for proxied apps so browsers fall back to TCP. Other UDP traffic and system-resolver DNS queries pass through unchanged; domain leaks are mitigated at connection time via read-only TLS SNI / HTTP `Host` forwarding.
- **Broker-launched processes:** Processes started through Windows brokers (COM/`svchost`, UWP activation, Windows services, Explorer "Open with") are not OS children of the originating app and must be added explicitly if you want them routed.
- **VPNs installed alongside (TUN mode):** Easy-Proxy is designed to replace system-wide TUN VPNs or route selected apps into a local proxy inbound (e.g., Hiddify/Xray/v2ray in **Proxy / System Proxy** mode, not TUN mode). Running a system-wide TUN VPN simultaneously may hijack or drop outbound traffic at the virtual adapter level.
- **Stopping the engine:** Closing Easy-Proxy (or an unexpected crash/watchdog recovery) immediately restores direct networking for new connections; active proxied connections are reset.
