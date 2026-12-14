# Easy-Proxy Windows NSIS Installer

Easy-Proxy ships a per-machine Windows NSIS installer built with Tauri v2 (`app/src-tauri/tauri.conf.json`, `app/src-tauri/tauri.bundle.conf.json`, and `app/src-tauri/nsis/hooks.nsh`).

---

## 1. Prerequisites

To build the installer from source on Windows 10/11 (x64):

1. **Rust toolchain (`stable-x86_64-pc-windows-msvc`)** and **Visual Studio Build Tools 2022** (C++ desktop workload / Windows SDK).
2. **Node.js and npm** (to build `app/ui` and run `@tauri-apps/cli` v2).
3. **Official WinDivert 2.2.2 binaries** (not committed to git):
   - Extract the official signed `WinDivert-2.2.2-A` release into:
     `third_party\windivert\WinDivert-2.2.2-A\`
   - Required files:
     - `third_party\windivert\WinDivert-2.2.2-A\x64\WinDivert.dll`
     - `third_party\windivert\WinDivert-2.2.2-A\x64\WinDivert64.sys`
     - `third_party\windivert\WinDivert-2.2.2-A\LICENSE`
   - See [THIRD_PARTY.md](THIRD_PARTY.md) for licensing and provenance requirements.
4. **NSIS 3.x toolchain:** Tauri's bundler automatically downloads and caches NSIS (e.g., 3.13) and `nsis_tauri_utils` under `%LOCALAPPDATA%\tauri` on the first bundle run (internet access required the first time).

> **Note for clean checkouts / CI:** `app/src-tauri/tauri.conf.json` intentionally omits `bundle.resources` so `cargo check` and `cargo test --workspace` succeed without `WinDivert` or `easy-proxy-service.exe` staged. `scripts/build-installer.ps1` builds `pb-service` (`easy-proxy-service.exe`), stages it alongside WinDivert into `target\windivert-staging\`, and merges `app/src-tauri/tauri.bundle.conf.json` at bundle time via `--config` (or `TAURI_CONFIG` during `-DryRun`).

---

## 2. Building the Installer

From the repository root (PowerShell 5.1+):

```powershell
# Validate config, NSIS hooks, WinDivert staging, and pb-service / approute-app checks
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1 -DryRun

# Build frontend, easy-proxy-service.exe, Easy-Proxy.exe, and NSIS setup
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1
```

Optional flags:

- `-DryRun` (alias `-CheckOnly`): Validates `tauri.conf.json`, `tauri.bundle.conf.json`, `nsis/hooks.nsh`, stages WinDivert into `target\windivert-staging\`, and runs `cargo check` without building the full setup `.exe`.
- `-WinDivertDir <path>`: Overrides the WinDivert 2.2.2 source directory (accepts either `WinDivert-2.2.2-A` or its `x64` folder).
- `-SkipFrontendInstall`: Skips automatic `npm ci` when `app\ui\node_modules` is absent.
- `-IgnoreVersionMismatches`: Passes `--ignore-version-mismatches` to `@tauri-apps/cli`.

On success, the script outputs the path, size, and SHA-256 hash of the generated setup executable at:

```text
target\release\bundle\nsis\Easy-Proxy_<version>_x64-setup.exe
```

> **Active `WinDivert` / service file-lock handling:** If `target\release\WinDivert64.sys` or `easy-proxy-service.exe` is already write-locked by a running `WinDivert` kernel driver or `EasyProxyService`, `build-installer.ps1` attempts `sc.exe stop WinDivert` when running elevated; if still locked (and `CARGO_TARGET_DIR` is not explicitly set), it automatically isolates the build in `target\installer-build\` so bundling succeeds cleanly without `os error 32`.

---

## 3. What the Installer Installs & Configures

1. **Per-machine installation (`installMode: "perMachine"`):**
   - Requests Administrator elevation (`RequestExecutionLevel admin`) and installs by default into `C:\Program Files\Easy-Proxy\`.
   - Installer language defaults automatically to the Windows UI language (`English` or `Farsi`, with `displayLanguageSelector: false`).
2. **Application, service & driver files (placed together in `$INSTDIR`):**
   - `Easy-Proxy.exe` (`mainBinaryName: "Easy-Proxy"`, built with a non-elevated `asInvoker` Windows manifest plus `Microsoft.Windows.Common-Controls` v6).
   - `easy-proxy-service.exe` (privileged WinDivert / relay service binary from `pb-service`).
   - `WinDivert.dll` (official unmodified signed user-mode loader).
   - `WinDivert64.sys` (official unmodified signed kernel driver).
   - `WinDivert-LICENSE.txt` (WinDivert LGPLv3/GPLv2 license text).
3. **Allowed User SID (`HKLM\Software\Easy-Proxy\AllowedUserSid`):**
   - During post-install, the installer records the installing desktop user's Windows SID (`S-1-...`, ignoring `S-1-5-18` LocalSystem if deployed under `SYSTEM`) in `HKLM\Software\Easy-Proxy` (`AllowedUserSid`, `REG_SZ`).
   - `easy-proxy-service.exe --service` reads `HKLM\Software\Easy-Proxy\AllowedUserSid` on startup (`crates/pb-service/src/win_service.rs`) and sets the Named Pipe SDDL DACL on `\\.\pipe\EasyProxyService` to `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<USER_SID>)` (falling back to `IU` interactive logged-on user if absent).
4. **Windows Service (`EasyProxyService`):**
   - Registers and starts the `EasyProxyService` Windows Service (`SERVICE_WIN32_OWN_PROCESS`, `start= auto`):
     ```cmd
     sc.exe create EasyProxyService binPath= "\"$INSTDIR\easy-proxy-service.exe\" --service" start= auto DisplayName= "Easy-Proxy Service"
     sc.exe start EasyProxyService
     ```
   - Because `EasyProxyService` runs with LocalSystem privileges in the background, standard (non-elevated) users running `Easy-Proxy.exe` (`asInvoker`) connect automatically over `\\.\pipe\EasyProxyService` with zero UAC prompts. Service logs rotate daily in `%ProgramData%\Easy-Proxy\logs\easy-proxy-service.log*`.
5. **Static Windows Defender Firewall rule (`NSIS_HOOK_POSTINSTALL`):**
   - Deletes any pre-existing `"Easy-Proxy Local Relay"` (and legacy `"AppRoute Local Relay"`) rule so upgrades remain idempotent, then creates **one static, program-scoped inbound TCP allow rule** targeting `easy-proxy-service.exe`:
     ```cmd
     netsh.exe advfirewall firewall add rule name="Easy-Proxy Local Relay" dir=in action=allow protocol=TCP program="$INSTDIR\easy-proxy-service.exe" profile=any enable=yes
     ```
   - This rule is required because `easy-proxy-service.exe`'s WinDivert redirect re-injects redirected TCP SYNs as inbound packets to its local relay listener; Windows Defender Firewall stays enabled on all profiles, and the relay strictly rejects any connection not recorded in `FlowTable`.
6. **Shortcuts, autostart & Add/Remove Programs registration:**
   - Start Menu shortcut (plus optional Desktop shortcut on the finish page, or always created in silent `/S` / passive `/P` installs).
   - Uninstall entry under `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Easy-Proxy`.
   - Because `Easy-Proxy.exe` uses an `asInvoker` manifest, user-enabled Windows autostart (`"Easy-Proxy"` Scheduled Task) runs in the standard user session without requiring `/RL HIGHEST` or triggering UAC prompts.
7. **WebView2 runtime:**
   - Uses `downloadBootstrapper` (`silent: true`) so Windows 10 machines missing the Microsoft Edge WebView2 Evergreen Runtime fetch it automatically during installation (Windows 11 already includes WebView2).
8. **Upgrades / in-place reinstalls (`NSIS_HOOK_PREINSTALL`):**
   - Stops `EasyProxyService` (`sc.exe stop EasyProxyService`), terminates `easy-proxy-service.exe` and `Easy-Proxy.exe`, and stops the `WinDivert` driver (`sc.exe stop WinDivert`) before overwriting files so `WinDivert64.sys` and service binaries are never file-locked.

---

## 4. What Uninstallation Removes

During uninstall (`uninstall.exe`), custom NSIS hooks (`app/src-tauri/nsis/hooks.nsh`) perform clean teardown:

1. **Pre-uninstall (`NSIS_HOOK_PREUNINSTALL`):**
   - Stops and deletes the `EasyProxyService` Windows Service (`sc.exe stop EasyProxyService`, `sc.exe delete EasyProxyService`).
   - Terminates any running `easy-proxy-service.exe` and `Easy-Proxy.exe`, and stops the `WinDivert` driver service (`sc.exe stop WinDivert`) so `WinDivert64.sys` can be deleted cleanly without a reboot.
   - Removes the `HKLM\Software\Easy-Proxy` registry key (`AllowedUserSid`) and the static `"Easy-Proxy Local Relay"` Windows Defender Firewall rule.
   - On standard uninstall (skipped during `/UPDATE`), deletes the `"Easy-Proxy"` logon Scheduled Task (`schtasks.exe /Delete /TN "Easy-Proxy" /F`).
2. **Core uninstall:**
   - Removes `Easy-Proxy.exe`, `easy-proxy-service.exe`, `WinDivert.dll`, `WinDivert64.sys`, `WinDivert-LICENSE.txt`, `uninstall.exe`, `$INSTDIR`, shortcuts, and Uninstall registry keys.
3. **User configuration & logs (`NSIS_HOOK_POSTUNINSTALL`):**
   - By default, user data in `%APPDATA%\Easy-Proxy\` (including `config\config.json`, `config\config.json.bak`, and `config\logs\easy-proxy.log*`) is **preserved**.
   - In interactive uninstalls (when not running silently `/S`, passively `/P`, or in `/UPDATE` mode), the uninstaller prompts whether to also delete `%APPDATA%\Easy-Proxy` and `%LOCALAPPDATA%\Easy-Proxy`, defaulting to **No** (keep user data).
   - Checking **"Delete the application data"** on the uninstall confirmation screen or passing `/DELETEAPPDATA` removes `%APPDATA%\Easy-Proxy` and `%LOCALAPPDATA%\Easy-Proxy` automatically.

### Silent Install / Uninstall Flags

- Silent install: `Easy-Proxy_0.1.0_x64-setup.exe /S` (optional `/D=C:\Custom\Path` — must be last and unquoted per NSIS rules)
- Silent uninstall (keeps user config/logs): `"C:\Program Files\Easy-Proxy\uninstall.exe" /S`
- Silent uninstall (also deletes user config/logs): `"C:\Program Files\Easy-Proxy\uninstall.exe" /S /DELETEAPPDATA`

---

## 5. Antivirus, WinDivert & Code Signing Notes

- **Official signed WinDivert binaries:** Easy-Proxy ships only the unmodified signed `WinDivert.dll` and `WinDivert64.sys` distributed by WinDivert 2.2.2 and never packs or obfuscates `Easy-Proxy.exe` or `easy-proxy-service.exe`. **Never re-sign or strip signatures from WinDivert.**
- **Antivirus false positives:** Because packet-diverting drivers (`WinDivert64.sys`) can inspect outbound TCP flows, some endpoint security tools flag or quarantine WinDivert-based applications or block driver loading. If Easy-Proxy reports a driver load failure, verify `WinDivert.dll` and `WinDivert64.sys` sit next to `easy-proxy-service.exe`, check Windows Defender / AV quarantine history, or add an exclusion for `C:\Program Files\Easy-Proxy\`.
- **Kernel anti-cheat conflicts:** Avoid routing games protected by kernel-level anti-cheat drivers while Easy-Proxy is active.
- **Authenticode Code Signing:** Unsigned builds trigger Microsoft Defender SmartScreen warnings. Before distributing release installers publicly, follow [docs/CODE_SIGNING.md](CODE_SIGNING.md) to sign `easy-proxy-service.exe` prior to bundling and configure Tauri v2 `bundle.windows` signing for `Easy-Proxy.exe`, the NSIS uninstaller, and `Easy-Proxy_<version>_x64-setup.exe`.
