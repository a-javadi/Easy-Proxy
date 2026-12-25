//! Crash-safe Windows Mobile Hotspot & ICS manager (`Adapter -> Hotspot`).
//!
//! - Uses Windows WinRT `NetworkOperatorTetheringManager` via hidden PowerShell 5.1
//!   (`CREATE_NO_WINDOW`) inside `EasyProxyService` (`LocalSystem`), requiring zero
//!   extra Rust WinRT crates or VC runtime DLLs.
//! - Passes any WPA2 passphrase exclusively via the `EP_HOTSPOT_PASSPHRASE` environment
//!   variable (never interpolated on the command line or logged).
//! - Persists `%ProgramData%\Easy-Proxy\hotspot-restore.json` before starting a hotspot
//!   so an unexpected crash cleanly restores state on the next service startup.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pb_core::{Event, EventSink, HotspotBand, HotspotConfig, HotspotStatus};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// Persisted snapshot used to recover Hotspot state after an unexpected crash.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotspotRestoreState {
    pub started_by_easy_proxy: bool,
    pub was_active_before: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_adapter_id: Option<String>,
}

impl HotspotRestoreState {
    pub fn default_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(pd) = std::env::var("ProgramData") {
                return PathBuf::from(pd)
                    .join("Easy-Proxy")
                    .join("hotspot-restore.json");
            }
        }
        std::env::temp_dir().join("easy-proxy-hotspot-restore.json")
    }

    pub fn load(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, data)?;
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)
    }

    pub fn remove(path: &Path) {
        let _ = fs::remove_file(path);
    }
}

/// Platform abstraction for controlling Windows Mobile Hotspot / ICS (unit-testable).
pub trait HotspotController: Send + Sync {
    fn status(&self) -> HotspotStatus;
    fn start(&self, cfg: &HotspotConfig, passphrase: Option<&str>)
        -> Result<HotspotStatus, String>;
    fn stop(&self) -> Result<HotspotStatus, String>;
}

/// Crash-safe lifecycle manager around a [`HotspotController`].
pub struct HotspotManager {
    controller: Arc<dyn HotspotController>,
    restore_path: PathBuf,
    started_by_us: bool,
}

impl HotspotManager {
    pub fn new(restore_path: PathBuf) -> Self {
        Self::with_controller(restore_path, Arc::new(PlatformHotspotController))
    }

    pub fn with_controller(restore_path: PathBuf, controller: Arc<dyn HotspotController>) -> Self {
        Self {
            controller,
            restore_path,
            started_by_us: false,
        }
    }

    /// Stops any hotspot left running by Easy-Proxy after a crash/power loss.
    pub fn recover_stale(&mut self, events: &EventSink) {
        if let Some(stale) = HotspotRestoreState::load(&self.restore_path) {
            if stale.started_by_easy_proxy && !stale.was_active_before {
                warn!("stopping stale Mobile Hotspot left active by prior Easy-Proxy session");
                if let Err(err) = self.controller.stop() {
                    events.emit(Event::Warning(format!(
                        "Failed to stop stale Mobile Hotspot from prior session: {err}"
                    )));
                }
            }
            HotspotRestoreState::remove(&self.restore_path);
        }
    }

    pub fn status(&self) -> HotspotStatus {
        self.controller.status()
    }

    pub fn start(
        &mut self,
        cfg: &HotspotConfig,
        passphrase: Option<&str>,
        events: &EventSink,
    ) -> Result<HotspotStatus, String> {
        let prior = self.controller.status();
        let was_active_before = if self.started_by_us {
            HotspotRestoreState::load(&self.restore_path)
                .map(|s| s.was_active_before)
                .unwrap_or(false)
        } else {
            prior.active
        };

        let snapshot = HotspotRestoreState {
            started_by_easy_proxy: true,
            was_active_before,
            source_adapter_id: cfg.source_adapter_id.clone(),
        };
        if let Err(err) = snapshot.save_atomic(&self.restore_path) {
            warn!(error = %err, "failed to persist hotspot-restore.json");
        }

        match self.controller.start(cfg, passphrase) {
            Ok(status) => {
                self.started_by_us = true;
                info!(
                    active = status.active,
                    source = ?status.source_adapter_id,
                    "Mobile Hotspot started"
                );
                events.emit(Event::HotspotStatus(status.clone()));
                Ok(status)
            }
            Err(err) => {
                if !self.started_by_us {
                    HotspotRestoreState::remove(&self.restore_path);
                }
                Err(err)
            }
        }
    }

    pub fn stop(&mut self, events: &EventSink) -> Result<HotspotStatus, String> {
        let res = self.controller.stop();
        self.started_by_us = false;
        HotspotRestoreState::remove(&self.restore_path);
        if let Ok(ref status) = res {
            events.emit(Event::HotspotStatus(status.clone()));
        }
        res
    }

    /// Restores hotspot state on service shutdown/drop (stops only if Easy-Proxy started it).
    pub fn restore_if_started(&mut self, events: &EventSink) {
        if !self.started_by_us {
            return;
        }
        let was_active = HotspotRestoreState::load(&self.restore_path)
            .map(|s| s.was_active_before)
            .unwrap_or(false);
        self.started_by_us = false;
        if !was_active {
            if let Err(err) = self.controller.stop() {
                events.emit(Event::Warning(format!(
                    "Failed to restore Mobile Hotspot state on shutdown: {err}"
                )));
            } else {
                info!("stopped Mobile Hotspot started by Easy-Proxy");
            }
        }
        HotspotRestoreState::remove(&self.restore_path);
    }
}

/// Validates a WPA2-PSK hotspot passphrase (8..=63 printable ASCII bytes).
pub fn validate_hotspot_passphrase(passphrase: &str) -> Result<(), String> {
    let len = passphrase.len();
    if !(8..=63).contains(&len) {
        return Err("Hotspot passphrase must be between 8 and 63 characters.".into());
    }
    if !passphrase.is_ascii() || passphrase.chars().any(char::is_control) {
        return Err("Hotspot passphrase must contain only printable ASCII characters.".into());
    }
    Ok(())
}

/// Production Windows Mobile Hotspot controller powered by WinRT `NetworkOperatorTetheringManager`.
pub struct PlatformHotspotController;

#[cfg(windows)]
impl HotspotController for PlatformHotspotController {
    fn status(&self) -> HotspotStatus {
        match run_ps_hotspot_status() {
            Ok(st) => st,
            Err(err) => HotspotStatus {
                supported: false,
                active: false,
                error: Some(err),
                ..HotspotStatus::default()
            },
        }
    }

    fn start(
        &self,
        cfg: &HotspotConfig,
        passphrase: Option<&str>,
    ) -> Result<HotspotStatus, String> {
        if let Some(pw) = passphrase {
            if !pw.is_empty() {
                validate_hotspot_passphrase(pw)?;
            }
        }
        if let Some(ref ssid) = cfg.ssid {
            let trimmed = ssid.trim();
            if trimmed.is_empty() || trimmed.len() > 32 {
                return Err("Hotspot SSID must be between 1 and 32 characters.".into());
            }
        }
        run_ps_hotspot_start(cfg, passphrase)
    }

    fn stop(&self) -> Result<HotspotStatus, String> {
        run_ps_hotspot_stop()
    }
}

#[cfg(not(windows))]
impl HotspotController for PlatformHotspotController {
    fn status(&self) -> HotspotStatus {
        HotspotStatus {
            supported: false,
            active: false,
            error: Some("Windows Mobile Hotspot is only supported on Windows.".into()),
            ..HotspotStatus::default()
        }
    }

    fn start(
        &self,
        _cfg: &HotspotConfig,
        _passphrase: Option<&str>,
    ) -> Result<HotspotStatus, String> {
        Err("Windows Mobile Hotspot is only supported on Windows.".into())
    }

    fn stop(&self) -> Result<HotspotStatus, String> {
        Err("Windows Mobile Hotspot is only supported on Windows.".into())
    }
}

#[cfg(windows)]
fn run_powershell(script: &str, env_vars: &[(&str, &str)]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut cmd = Command::new("powershell.exe");
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .args(["-NoProfile", "-NonInteractive", "-Command", script]);
    for &(k, v) in env_vars {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke powershell.exe: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        return Err(if msg.is_empty() {
            format!("powershell exited with {:?}", out.status.code())
        } else {
            msg
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(windows)]
const PS_WINRT_PREAMBLE: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime] | Out-Null
[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime] | Out-Null
[Windows.Networking.NetworkOperators.TetheringWiFiBand, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime] | Out-Null

function Await-Op($op, $resultType) {
    $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    })[0].MakeGenericMethod($resultType)
    $task = $m.Invoke($null, @($op))
    $task.Wait(15000) | Out-Null
    return $task.Result
}
function Await-Action($op) {
    $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction'
    })[0]
    $task = $m.Invoke($null, @($op))
    $task.Wait(15000) | Out-Null
}
function Get-SourceProfile([string]$adapterGuid) {
    if (-not [string]::IsNullOrWhiteSpace($adapterGuid)) {
        $clean = $adapterGuid.Trim().Trim('{','}').ToLowerInvariant()
        $profiles = [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()
        foreach ($p in $profiles) {
            if ($p.NetworkAdapter -and $p.NetworkAdapter.NetworkAdapterId.ToString().ToLowerInvariant() -eq $clean) {
                return $p
            }
        }
    }
    return [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
}
function Emit-Status($mgr, [string]$srcGuid, [string]$errMsg) {
    $apAdapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*' -and $_.Status -eq 'Up'
    } | Select-Object -First 1
    $apGuid = $null; $apName = $null; $subnet = $null
    if ($apAdapter) {
        $apGuid = $apAdapter.InterfaceGuid
        $apName = $apAdapter.Name
        $ip = Get-NetIPAddress -InterfaceIndex $apAdapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ip -and $ip.IPAddress) {
            $parts = $ip.IPAddress.Split('.')
            if ($parts.Length -eq 4) { $subnet = "$($parts[0]).$($parts[1]).$($parts[2]).0/$($ip.PrefixLength)" }
        }
    }
    $bandStr = 'auto'
    $ssidStr = $null
    $active = $false
    $clients = 0
    $supported = ($null -ne $mgr)
    if ($mgr) {
        $cfg = $mgr.GetCurrentAccessPointConfiguration()
        $ssidStr = $cfg.Ssid
        switch ($cfg.Band.ToString()) {
            'TwoPointFourGigahertz' { $bandStr = 'ghz24' }
            'FiveGigahertz' { $bandStr = 'ghz5' }
            default { $bandStr = 'auto' }
        }
        $active = ($mgr.TetheringOperationalState.ToString() -eq 'On')
        $clients = [uint32]$mgr.ClientCount
    }
    [pscustomobject]@{
        supported = $supported
        active = $active
        ssid = $ssidStr
        band = $bandStr
        adapter_id = $apGuid
        adapter_name = $apName
        subnet_cidr = $subnet
        client_count = $clients
        source_adapter_id = $(if ([string]::IsNullOrWhiteSpace($srcGuid)) { $null } else { $srcGuid })
        error = $(if ([string]::IsNullOrWhiteSpace($errMsg)) { $null } else { $errMsg })
    } | ConvertTo-Json -Compress
}
"#;

#[cfg(windows)]
fn run_ps_hotspot_status() -> Result<HotspotStatus, String> {
    let script = format!(
        r#"{PS_WINRT_PREAMBLE}
$profile = Get-SourceProfile ''
if (-not $profile) {{
    Emit-Status $null '' 'No active network connection profile found for Mobile Hotspot.'
    exit 0
}}
try {{
    $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
    $srcGuid = if ($profile.NetworkAdapter) {{ "{{$($profile.NetworkAdapter.NetworkAdapterId.ToString().ToUpperInvariant())}}" }} else {{ '' }}
    Emit-Status $mgr $srcGuid ''
}} catch {{
    Emit-Status $null '' $_.Exception.Message
}}
"#
    );
    let out = run_powershell(&script, &[])?;
    serde_json::from_str::<HotspotStatus>(&out)
        .map_err(|e| format!("failed to parse hotspot status JSON: {e} (raw: {out})"))
}

#[cfg(windows)]
fn run_ps_hotspot_start(
    cfg: &HotspotConfig,
    passphrase: Option<&str>,
) -> Result<HotspotStatus, String> {
    let band_name = match cfg.band {
        HotspotBand::Auto => "Auto",
        HotspotBand::Ghz24 => "TwoPointFourGigahertz",
        HotspotBand::Ghz5 => "FiveGigahertz",
    };
    let src = cfg.source_adapter_id.as_deref().unwrap_or("");
    let ssid = cfg.ssid.as_deref().unwrap_or("");
    let mut envs = vec![
        ("EP_HOTSPOT_SRC", src),
        ("EP_HOTSPOT_SSID", ssid),
        ("EP_HOTSPOT_BAND", band_name),
    ];
    if let Some(pw) = passphrase {
        envs.push(("EP_HOTSPOT_PASSPHRASE", pw));
    }

    let script = format!(
        r#"{PS_WINRT_PREAMBLE}
$profile = Get-SourceProfile $env:EP_HOTSPOT_SRC
if (-not $profile) {{
    throw 'No matching internet connection profile found for the selected source adapter.'
}}
Start-Service -Name 'icssvc' -ErrorAction SilentlyContinue
$mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
$ap = $mgr.GetCurrentAccessPointConfiguration()
$dirty = $false
if (-not [string]::IsNullOrWhiteSpace($env:EP_HOTSPOT_SSID)) {{
    $ap.Ssid = $env:EP_HOTSPOT_SSID.Trim()
    $dirty = $true
}}
if (-not [string]::IsNullOrEmpty($env:EP_HOTSPOT_PASSPHRASE)) {{
    $ap.Passphrase = $env:EP_HOTSPOT_PASSPHRASE
    $dirty = $true
}}
if ($env:EP_HOTSPOT_BAND -eq 'TwoPointFourGigahertz') {{
    $ap.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::TwoPointFourGigahertz
    $dirty = $true
}} elseif ($env:EP_HOTSPOT_BAND -eq 'FiveGigahertz') {{
    $ap.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::FiveGigahertz
    $dirty = $true
}}
if ($dirty) {{
    if ($mgr.TetheringOperationalState.ToString() -eq 'On') {{
        $null = Await-Op ($mgr.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    }}
    Await-Action ($mgr.ConfigureAccessPointAsync($ap))
}}
if ($mgr.TetheringOperationalState.ToString() -ne 'On') {{
    $res = Await-Op ($mgr.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    if ($res.Status.ToString() -ne 'Success') {{
        throw "Mobile Hotspot failed to start: $($res.Status) $($res.AdditionalErrorMessage)"
    }}
}}
Start-Sleep -Milliseconds 500
$srcGuid = if ($profile.NetworkAdapter) {{ "{{$($profile.NetworkAdapter.NetworkAdapterId.ToString().ToUpperInvariant())}}" }} else {{ '' }}
Emit-Status $mgr $srcGuid ''
"#
    );
    let out = run_powershell(&script, &envs)?;
    serde_json::from_str::<HotspotStatus>(&out)
        .map_err(|e| format!("failed to parse hotspot start JSON: {e} (raw: {out})"))
}

#[cfg(windows)]
fn run_ps_hotspot_stop() -> Result<HotspotStatus, String> {
    let script = format!(
        r#"{PS_WINRT_PREAMBLE}
$profile = Get-SourceProfile ''
if (-not $profile) {{
    Emit-Status $null '' ''
    exit 0
}}
try {{
    $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
}} catch {{
    $msg = $_.Exception.Message
    if ($msg -match '0x80070426|has not been started') {{
        Emit-Status $null '' ''
        exit 0
    }}
    throw
}}
if ($mgr.TetheringOperationalState.ToString() -eq 'On') {{
    $res = Await-Op ($mgr.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    if ($res.Status.ToString() -ne 'Success') {{
        throw "Mobile Hotspot failed to stop: $($res.Status) $($res.AdditionalErrorMessage)"
    }}
}}
$srcGuid = if ($profile.NetworkAdapter) {{ "{{$($profile.NetworkAdapter.NetworkAdapterId.ToString().ToUpperInvariant())}}" }} else {{ '' }}
Emit-Status $mgr $srcGuid ''
"#
    );
    match run_powershell(&script, &[]) {
        Ok(out) => serde_json::from_str::<HotspotStatus>(&out)
            .map_err(|e| format!("failed to parse hotspot stop JSON: {e} (raw: {out})")),
        Err(err) if is_hotspot_service_not_running_error(&err) => Ok(HotspotStatus {
            supported: false,
            active: false,
            ..HotspotStatus::default()
        }),
        Err(err) => Err(err),
    }
}

/// Returns `true` when Windows reports that `icssvc` (Windows Mobile Hotspot Service)
/// is not started (`ERROR_SERVICE_NOT_ACTIVE`, `0x80070426`), meaning the hotspot is already off.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_hotspot_service_not_running_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("0x80070426") || lower.contains("has not been started")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use uuid::Uuid;

    struct MockHotspotController {
        state: Mutex<HotspotStatus>,
        starts: Mutex<u32>,
        stops: Mutex<u32>,
    }

    impl MockHotspotController {
        fn new(initial_active: bool) -> Self {
            Self {
                state: Mutex::new(HotspotStatus {
                    supported: true,
                    active: initial_active,
                    ssid: Some("EasyProxy".into()),
                    band: HotspotBand::Auto,
                    adapter_id: Some("{AP-GUID}".into()),
                    adapter_name: Some("Local Area Connection* 10".into()),
                    subnet_cidr: Some("192.168.137.0/24".into()),
                    client_count: if initial_active { 1 } else { 0 },
                    source_adapter_id: None,
                    error: None,
                }),
                starts: Mutex::new(0),
                stops: Mutex::new(0),
            }
        }
    }

    impl HotspotController for MockHotspotController {
        fn status(&self) -> HotspotStatus {
            self.state.lock().unwrap().clone()
        }

        fn start(
            &self,
            cfg: &HotspotConfig,
            _passphrase: Option<&str>,
        ) -> Result<HotspotStatus, String> {
            *self.starts.lock().unwrap() += 1;
            let mut st = self.state.lock().unwrap();
            st.active = true;
            st.ssid = cfg.ssid.clone().or(st.ssid.clone());
            st.band = cfg.band;
            st.source_adapter_id = cfg.source_adapter_id.clone();
            Ok(st.clone())
        }

        fn stop(&self) -> Result<HotspotStatus, String> {
            *self.stops.lock().unwrap() += 1;
            let mut st = self.state.lock().unwrap();
            st.active = false;
            st.client_count = 0;
            Ok(st.clone())
        }
    }

    #[test]
    fn hotspot_manager_lifecycle_and_crash_recovery() {
        let path = std::env::temp_dir().join(format!("ep_hotspot_restore_{}.json", Uuid::new_v4()));
        let ctrl = Arc::new(MockHotspotController::new(false));
        let events = EventSink::new(16);
        let mut mgr = HotspotManager::with_controller(path.clone(), ctrl.clone());

        let cfg = HotspotConfig {
            enabled: true,
            source_adapter_id: Some("{ETH-1}".into()),
            ssid: Some("MyLaptopAP".into()),
            band: HotspotBand::Ghz5,
            ..HotspotConfig::default()
        };

        let st = mgr.start(&cfg, Some("SuperSecret123"), &events).unwrap();
        assert!(st.active);
        assert_eq!(st.ssid.as_deref(), Some("MyLaptopAP"));
        assert!(path.exists());

        // Restore on shutdown stops hotspot and removes restore file.
        mgr.restore_if_started(&events);
        assert!(!ctrl.status().active);
        assert!(!path.exists());
        assert_eq!(*ctrl.stops.lock().unwrap(), 1);

        // Simulate stale crash file left behind while hotspot remained active.
        let stale = HotspotRestoreState {
            started_by_easy_proxy: true,
            was_active_before: false,
            source_adapter_id: Some("{ETH-1}".into()),
        };
        stale.save_atomic(&path).unwrap();
        ctrl.start(&cfg, None).unwrap();
        assert!(ctrl.status().active);

        mgr.recover_stale(&events);
        assert!(!ctrl.status().active);
        assert!(!path.exists());
    }

    #[test]
    fn validates_hotspot_passphrase() {
        assert!(validate_hotspot_passphrase("short").is_err());
        assert!(validate_hotspot_passphrase(&"a".repeat(64)).is_err());
        assert!(validate_hotspot_passphrase("bad\npass123").is_err());
        assert!(validate_hotspot_passphrase("GoodPass123!").is_ok());
    }

    #[test]
    fn recognizes_stopped_icssvc_error_as_already_off() {
        assert!(is_hotspot_service_not_running_error(
            "Exception from HRESULT: 0x80070426"
        ));
        assert!(is_hotspot_service_not_running_error(
            "The service has not been started."
        ));
        assert!(!is_hotspot_service_not_running_error("Access denied"));
    }
}
