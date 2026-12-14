# Third-Party Components & License Audit

Easy-Proxy itself is dual-licensed under **`MIT OR Apache-2.0`** (see workspace [Cargo.toml](../Cargo.toml)). This document inventories all third-party drivers, installers, runtimes, frontend packages, fonts, and Rust crates shipped with or linked by Easy-Proxy, with versions verified against `Cargo.toml`, `Cargo.lock`, `app/ui/package.json`, and `app/ui/package-lock.json`.

---

## 1. Kernel Driver & Packet Interception

### WinDivert 2.2.2

- **Project:** WinDivert (Windows Packet Divert) by basil00
- **Homepage:** https://reqrypt.org/windivert.html
- **Repository:** https://github.com/basil00/WinDivert
- **License:** Dual-licensed under **GNU Lesser General Public License v3 (LGPLv3)** or **GNU General Public License v2 (GPLv2)**.
- **How Easy-Proxy uses it:**
  - `pb-intercept` dynamically loads `WinDivert.dll` at runtime via `libloading` (`crates/pb-intercept/src/windows/windivert_ffi.rs`) rather than statically linking against WinDivert.
  - Easy-Proxy ships the **official, unmodified, signed** x64 binaries (`WinDivert.dll` and `WinDivert64.sys` from `WinDivert-2.2.2-A\x64\`) alongside `WinDivert-LICENSE.txt` in the installation directory (`C:\Program Files\Easy-Proxy\`).
- **LGPLv3 Replacement Notice:** Under the terms of the LGPLv3, end users are permitted to replace the dynamically loaded `WinDivert.dll` in the Easy-Proxy installation directory with a modified or compatible ABI-equivalent build of `WinDivert.dll` for use with Easy-Proxy. (Note: Windows Driver Signature Enforcement requires kernel-mode drivers such as `WinDivert64.sys` to retain a valid kernel-mode signature.)
- **Code-signing constraint:** Never re-sign or strip signatures from `WinDivert.dll` or `WinDivert64.sys` (see [CODE_SIGNING.md](CODE_SIGNING.md)).

---

## 2. Desktop Shell, WebView2 & Installer Tooling

| Component | Version / Config | License | Notes |
|---|---|---|---|
| **Tauri v2** (`tauri`, `tauri-build`, `tauri-plugin-dialog`, `@tauri-apps/api`) | `2.13.1` / `2.8.1` / `2.9.0` / `2.13.0` | `MIT OR Apache-2.0` | Desktop shell, tray icon, native file dialog, and IPC bridge. |
| **Microsoft Edge WebView2 Runtime** | `downloadBootstrapper` (`silent: true`) | Microsoft Software License Terms (Proprietary redistributable) | Pre-installed on Windows 11; on Windows 10 machines without WebView2, the NSIS installer invokes the Microsoft Edge WebView2 Evergreen Bootstrapper automatically. |
| **NSIS (Nullsoft Scriptable Install System)** | `3.x` (cached by Tauri bundler, e.g. 3.13) | `zlib/libpng` (with CPL / bzip2 / LZMA installer stub components) | Generates the per-machine Windows installer (`Easy-Proxy_<version>_x64-setup.exe`) and `uninstall.exe`. |

---

## 3. Frontend Libraries & Bundled Fonts (`app/ui`)

All frontend assets and fonts are bundled locally into `app/ui/dist` by Vite so the webview makes zero external network requests.

| Package | `package.json` Range | Locked Version | License | Purpose |
|---|---|---|---|---|
| `react` / `react-dom` | `^18.3.1` | `18.3.1` | `MIT` | UI component runtime |
| `@xyflow/react` | `^12.4.4` | `12.12.1` | `MIT` | Interactive app-to-proxy graph canvas |
| `zustand` | `^5.0.3` | `5.1.0` | `MIT` | Client-side application state store |
| `i18next` | `^24.2.2` | `24.2.3` | `MIT` | Localization runtime (English & Persian) |
| `react-i18next` | `^15.4.0` | `15.7.4` | `MIT` | React bindings for `i18next` |
| `lucide-react` | `^0.475.0` | `0.475.0` | `ISC` | Vector UI icons |
| `tailwindcss` | `^3.4.17` | `3.4.19` | `MIT` | Utility CSS styling (build-time) |
| `@tauri-apps/api` | `^2.2.0` | `2.13.0` | `Apache-2.0 OR MIT` | Tauri IPC client bindings |
| `@fontsource/inter` | `^5.2.0` | `5.3.2` | `OFL-1.1` (SIL Open Font License 1.1) | Bundled Latin UI font |
| `@fontsource/vazirmatn` | `^5.2.0` | `5.3.1` | `OFL-1.1` (SIL Open Font License 1.1) | Bundled Persian/RTL UI font |

---

## 4. Key Rust Crates (`Cargo.toml` / `Cargo.lock`)

Direct workspace dependencies declared in root [Cargo.toml](../Cargo.toml) (plus `tauri` crates in [app/src-tauri/Cargo.toml](../app/src-tauri/Cargo.toml)):

| Crate | Workspace Spec | Locked Version | License | Purpose |
|---|---|---|---|---|
| `tokio` | `1` (`full`) | `1.54.2` | `MIT` | Async runtime, TCP relay, Named Pipe IPC |
| `ferrisetw` | `1.2` | `1.2.0` | `MIT OR Apache-2.0` | Windows ETW `Microsoft-Windows-Kernel-Process` events |
| `windows` (`windows-rs`) | `0.58` | `0.58.0` | `MIT OR Apache-2.0` | Win32 APIs (SCM, Named Pipes, SDDL/SID, Registry, Shell, IP Helper) |
| `keyring` | `3` (`windows-native`) | `3.6.3` | `MIT OR Apache-2.0` | Windows Credential Manager secret storage |
| `zeroize` | `1` | `1.9.2` | `Apache-2.0 OR MIT` | In-memory secret scrubbing (`ServiceCredentials`) |
| `proptest` | `1` (`dev-dependency`) | `1.12.0` | `MIT OR Apache-2.0` | Property-based parser testing (`pb-proxy`, `pb-relay`) |
| `serde` | `1` (`derive`) | `1.0.230` | `MIT OR Apache-2.0` | Serialization framework |
| `serde_json` | `1` | `1.0.157` | `MIT OR Apache-2.0` | Config JSON & JSON-RPC v1 framing |
| `ipnet` | `2` | `2.12.3` | `MIT OR Apache-2.0` | CIDR parsing & `bypass_cidrs` matching |
| `clap` | `4` (`derive`) | `4.6.10` | `MIT OR Apache-2.0` | `pb-cli`, `pb-spike`, and `easy-proxy-service` CLI parsing |
| `arc-swap` | `1` | `1.9.5` | `MIT OR Apache-2.0` | Lock-free atomic rule/config hot-reload |
| `dashmap` | `6` | `6.2.1` | `MIT` | Concurrent flow table, PID map, credential map, health cache |
| `libloading` | `0.8` | `0.8.9` | `ISC` | Runtime loading of `WinDivert.dll` |
| `socket2` | `0.5` | `0.5.10` | `MIT OR Apache-2.0` | TCP keepalive & low-level socket configuration |
| `url` | `2` | `2.5.9` | `MIT OR Apache-2.0` | Proxy URL parsing and redaction |
| `uuid` | `1` (`v4`, `serde`) | `1.29.3` | `Apache-2.0 OR MIT` | Stable IDs for proxies, apps, and child rules |
| `directories` | `6` | `6.0.0` | `MIT OR Apache-2.0` | OS-standard `%APPDATA%` / `%LOCALAPPDATA%` path resolution |
| `chrono` | `0.4` (`serde`) | `0.4.46` | `MIT OR Apache-2.0` | Event & health-check timestamps |
| `base64` | `0.22` | `0.22.1` | `MIT OR Apache-2.0` | HTTP Basic `Proxy-Authorization` & icon data URLs |
| `png` | `0.17` | `0.17.16` | `MIT OR Apache-2.0` | Extracted executable icon encoding |
| `anyhow` | `1` | `1.0.105` | `MIT OR Apache-2.0` | Application error context |
| `thiserror` | `2` | `2.0.21` | `MIT OR Apache-2.0` | Typed library errors |
| `tracing` | `0.1` | `0.1.44` | `MIT` | Structured logging |
| `tracing-appender` | `0.2` | `0.2.5` | `MIT` | Daily rotating file logs |
| `tracing-subscriber` | `0.3` (`env-filter`) | `0.3.23` | `MIT` | Log formatting & env filtering |

> **Fuzzing workspace (`fuzz/`):** The standalone `fuzz/` crate (not compiled into Easy-Proxy release binaries) uses `libfuzzer-sys` `0.4` (`MIT OR Apache-2.0` / NCSA) for nightly `cargo fuzz` testing on Linux/macOS/WSL2.
