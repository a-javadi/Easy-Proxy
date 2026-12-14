# Easy-Proxy Windows Code Signing Guide

This guide covers Authenticode code signing for public Windows distribution of Easy-Proxy (`Easy-Proxy.exe`, `easy-proxy-service.exe`, the NSIS uninstaller, and `Easy-Proxy_<version>_x64-setup.exe`).

---

## 1. Critical Rule: Never Re-Sign WinDivert

> [!CAUTION]
> **NEVER modify, strip, or re-sign `WinDivert.dll` or `WinDivert64.sys`.**
>
> Easy-Proxy ships the official unmodified binaries from **WinDivert 2.2.2** (`WinDivert-2.2.2-A\x64\`), which carry basil00's official Authenticode and kernel driver signatures required by Windows Driver Signature Enforcement (DSE). Re-signing or modifying `WinDivert64.sys` breaks its kernel signature and prevents the driver from loading on standard Windows 10/11 systems.

Verify the staged WinDivert binaries are intact before bundling:

```powershell
signtool.exe verify /pa /v .\target\windivert-staging\WinDivert.dll
signtool.exe verify /kp /v .\target\windivert-staging\WinDivert64.sys
```

---

## 2. Certificate Types & SmartScreen Notes

| Certificate Type | Typical Storage | SmartScreen Reputation | Notes |
|---|---|---|---|
| **EV Code Signing** (Extended Validation) | FIPS 140-2/3 hardware token / HSM / Azure Trusted Signing / cloud KMS | Historically received immediate or faster Microsoft Defender SmartScreen trust | Recommended if publishing broadly to non-technical end users; private key is non-exportable. |
| **OV Code Signing** (Organization Validation) | Hardware token / HSM / cloud KMS (post-2023 CA/B Forum rules) | Builds reputation over downloads & time; new certificates still trigger SmartScreen "Unknown publisher" until reputation accrues | Valid SHA-256 Authenticode signature; ensure consistent publisher identity across releases. |
| **Self-signed / local test cert** | Windows Cert Store (`Cert:\CurrentUser\My`) | Not trusted on other machines | Useful only for local pipeline dry runs after trusting the cert in `Root` / `TrustedPublisher` on a test VM. |

> **Note:** Since June 2023, CA/Browser Forum baseline requirements mandate hardware-backed / HSM storage for publicly trusted OV and EV code signing certificates (for example YubiKey/SafeNet token, DigiCert KeyLocker, Sectigo cloud signing, or Microsoft Trusted Signing).

### RFC 3161 SHA-256 Timestamp Servers (`/tr` + `/td SHA256`)

Always attach an RFC 3161 SHA-256 timestamp so signatures remain valid after the signing certificate expires:

- **DigiCert:** `http://timestamp.digicert.com`
- **Sectigo:** `http://timestamp.sectigo.com`
- **GlobalSign:** `http://timestamp.globalsign.com/tsa/r6advanced1`

---

## 3. Signing Order (Important for Tauri `bundle.resources`)

Tauri v2's `bundle.windows` signing integration signs the main application executable (`Easy-Proxy.exe`), the generated NSIS uninstaller, and the outer NSIS setup executable (`Easy-Proxy_<version>_x64-setup.exe`), **but does not automatically sign extra executables included via `bundle.resources`**.

Because `easy-proxy-service.exe` is staged into `target\windivert-staging\` and packaged via `app/src-tauri/tauri.bundle.conf.json` (`bundle.resources`), sign binaries in this exact order:

1. **`easy-proxy-service.exe`** — sign *after* building `pb-service` and staging to `target\windivert-staging\easy-proxy-service.exe`, *before* running `tauri build`.
2. **`Easy-Proxy.exe`** — signed automatically by Tauri v2 during `tauri build` (or manually before NSIS packaging).
3. **NSIS uninstaller + `Easy-Proxy_<version>_x64-setup.exe`** — signed automatically by Tauri v2 during `tauri build` (note: if signing manually outside Tauri, the uninstaller embedded inside the setup `.exe` can only be signed via Tauri's bundler hook or an NSIS `!finalize` / `signCommand` step).
4. **Never re-sign** `WinDivert.dll` or `WinDivert64.sys`.

---

## 4. `signtool.exe` Commands

`signtool.exe` is included with the Windows 10/11 SDK (e.g., `C:\Program Files (x86)\Windows Kits\10\bin\<sdk-version>\x64\signtool.exe`).

### Sign a single binary (by certificate SHA-1 thumbprint)

```powershell
signtool.exe sign `
  /fd SHA256 `
  /sha1 "<CERT_THUMBPRINT>" `
  /tr "http://timestamp.digicert.com" `
  /td SHA256 `
  /d "Easy-Proxy" `
  /v `
  "<PATH_TO_BINARY>"
```

If using a hardware token or cloud KSP that needs a specific subject name instead of thumbprint, use `/n "<Subject Common Name>"` (or `/csp` + `/kc` for HSM/KSP keys).

### Example: Sign `easy-proxy-service.exe` before bundling

```powershell
# 1. Build the privileged service binary
cargo build --release -p pb-service --bin easy-proxy-service

# 2. Stage and sign easy-proxy-service.exe (do NOT touch WinDivert.dll / WinDivert64.sys)
New-Item -ItemType Directory -Force -Path .\target\windivert-staging | Out-Null
Copy-Item .\target\release\easy-proxy-service.exe .\target\windivert-staging\easy-proxy-service.exe -Force

signtool.exe sign `
  /fd SHA256 `
  /sha1 "<CERT_THUMBPRINT>" `
  /tr "http://timestamp.digicert.com" `
  /td SHA256 `
  /d "Easy-Proxy Service" `
  /v `
  .\target\windivert-staging\easy-proxy-service.exe
```

### Verify signatures

Verify user-mode executables and the installer with `/pa` (Windows Authenticode policy) and `/v` (verbose chain & timestamp output):

```powershell
signtool.exe verify /pa /v .\target\windivert-staging\easy-proxy-service.exe
signtool.exe verify /pa /v .\target\release\Easy-Proxy.exe
signtool.exe verify /pa /v .\target\release\bundle\nsis\Easy-Proxy_0.1.0_x64-setup.exe
```

To verify both the setup installer and installed binaries after a test installation:

```powershell
signtool.exe verify /pa /v "C:\Program Files\Easy-Proxy\Easy-Proxy.exe"
signtool.exe verify /pa /v "C:\Program Files\Easy-Proxy\easy-proxy-service.exe"
signtool.exe verify /pa /v "C:\Program Files\Easy-Proxy\uninstall.exe"
signtool.exe verify /pa /v "C:\Program Files\Easy-Proxy\WinDivert.dll"
signtool.exe verify /kp /v "C:\Program Files\Easy-Proxy\WinDivert64.sys"
```

---

## 5. Tauri v2 `bundle.windows` Configuration

Configure Tauri v2 signing in `app/src-tauri/tauri.conf.json` (or pass a release-signing overlay JSON via `--config` to `tauri build` so local unsigned dev builds keep working without a token plugged in).

### Option A: Certificate in Windows Certificate Store (`certificateThumbprint`)

```json
{
  "bundle": {
    "windows": {
      "certificateThumbprint": "<40-HEX-CHAR-SHA1-THUMBPRINT>",
      "digestAlgorithm": "sha256",
      "timestampUrl": "http://timestamp.digicert.com",
      "tsp": true
    }
  }
}
```

- `tsp: true` instructs Tauri to pass `/tr` + `/td sha256` (RFC 3161 timestamping) instead of legacy Authenticode `/t`.

### Option B: Custom `signCommand` (CI, Azure Trusted Signing, or cloud HSM)

When using a custom wrapper script or cloud signing CLI (where `%1` is substituted by Tauri with the binary path—covering `Easy-Proxy.exe`, the NSIS uninstaller, and `Easy-Proxy_<version>_x64-setup.exe`):

```json
{
  "bundle": {
    "windows": {
      "signCommand": "signtool.exe sign /fd SHA256 /sha1 <CERT_THUMBPRINT> /tr http://timestamp.digicert.com /td SHA256 /d Easy-Proxy %1"
    }
  }
}
```

> **Tip for CI releases:** Keep signing settings in a separate JSON overlay (for example `tauri.sign.conf.json`, gitignored or populated from CI secrets) and pass it alongside `app/src-tauri/tauri.bundle.conf.json` during release builds, after signing `target\windivert-staging\easy-proxy-service.exe`.
