//! Windows Service Control Manager (SCM) integration, HKLM `AllowedUserSid` lookup,
//! and foreground `--helper` / `--standalone` execution runners.

use pb_core::Config;

use crate::pipe::{validate_sid_str, PipeError};
use crate::protocol::ServiceMode;

/// Registry subkey under `HKEY_LOCAL_MACHINE` read as fallback in `--service` mode.
pub const SERVICE_REGISTRY_KEY: &str = r"Software\Easy-Proxy";

/// Registry `REG_SZ` value name storing the installing user's SID (`S-1-...`).
pub const ALLOWED_USER_SID_VALUE: &str = "AllowedUserSid";

/// Default Windows service name passed to SCM (`SERVICE_TABLE_ENTRYW`).
pub const DEFAULT_SERVICE_NAME: &str = "EasyProxyService";

/// Parameters used to launch the service pipe & engine runtime.
#[derive(Debug, Clone)]
pub struct ServiceLaunchParams {
    pub service_name: String,
    pub pipe_name: String,
    pub allowed_sid: Option<String>,
    pub initial_config: Config,
}

/// Resolves the effective `allowed_sid` for the Named Pipe DACL.
///
/// Precedence:
/// 1. Explicit CLI `--allowed-sid` (validated strictly)
/// 2. In `--service` mode on Windows: `HKLM\Software\Easy-Proxy\AllowedUserSid`
/// 3. `None` (pipe falls back to `IU` interactive logged-on user)
pub fn resolve_effective_allowed_sid(
    cli_sid: Option<&str>,
    mode: ServiceMode,
) -> Result<Option<String>, PipeError> {
    if let Some(sid) = cli_sid {
        let trimmed = sid.trim();
        validate_sid_str(trimmed)?;
        return Ok(Some(trimmed.to_string()));
    }
    if mode == ServiceMode::Service {
        #[cfg(windows)]
        return Ok(read_hklm_allowed_user_sid());
    }
    Ok(None)
}

#[cfg(windows)]
mod win {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use anyhow::{bail, Context, Result};
    use pb_core::Config;
    use tokio::sync::watch;
    use tracing::{error, info, warn};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SUCCESS, NO_ERROR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
        REG_VALUE_TYPE,
    };
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    use super::{ServiceLaunchParams, ALLOWED_USER_SID_VALUE, SERVICE_REGISTRY_KEY};
    use crate::pipe::{validate_sid_str, PipeServer, PipeServerConfig};
    use crate::protocol::ServiceMode;
    use crate::runtime::ServiceRuntime;

    const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: `self.0` was opened by `RegOpenKeyExW` and has not been closed yet.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    /// Reads `HKLM\Software\Easy-Proxy\AllowedUserSid` (`REG_SZ`) if present and valid.
    pub fn read_hklm_allowed_user_sid() -> Option<String> {
        let subkey_wide: Vec<u16> = OsStr::new(SERVICE_REGISTRY_KEY)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let value_wide: Vec<u16> = OsStr::new(ALLOWED_USER_SID_VALUE)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey = HKEY::default();
        // SAFETY: `subkey_wide` is NUL-terminated UTF-16; `hkey` is closed by `_key_guard`.
        let open_err = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_wide.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if open_err != ERROR_SUCCESS {
            return None;
        }
        let _key_guard = RegKeyGuard(hkey);

        let mut val_type = REG_VALUE_TYPE::default();
        let mut byte_len: u32 = 0;
        // SAFETY: First `RegQueryValueExW` call queries value type and required byte size.
        let size_err = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(value_wide.as_ptr()),
                None,
                Some(&mut val_type),
                None,
                Some(&mut byte_len),
            )
        };
        if size_err != ERROR_SUCCESS || val_type != REG_SZ || byte_len == 0 || byte_len > 2048 {
            return None;
        }

        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = u32::try_from(buf.len() * 2).ok()?;
        // SAFETY: `buf` provides `actual_bytes` writable bytes aligned to `u16`.
        let read_err = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(value_wide.as_ptr()),
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr().cast()),
                Some(&mut actual_bytes),
            )
        };
        if read_err != ERROR_SUCCESS || val_type != REG_SZ {
            return None;
        }

        let valid_u16s = (actual_bytes as usize / 2).min(buf.len());
        let raw = String::from_utf16_lossy(&buf[..valid_u16s]);
        let trimmed = raw.trim_matches('\0').trim();
        if trimmed.is_empty() {
            return None;
        }
        match validate_sid_str(trimmed) {
            Ok(valid) => Some(valid.to_string()),
            Err(err) => {
                warn!(
                    key = SERVICE_REGISTRY_KEY,
                    value = ALLOWED_USER_SID_VALUE,
                    error = %err,
                    "ignoring invalid AllowedUserSid in registry"
                );
                None
            }
        }
    }

    struct ServiceCtrlState {
        status_handle: AtomicUsize,
        stop_tx: watch::Sender<bool>,
    }

    static SERVICE_PARAMS: OnceLock<ServiceLaunchParams> = OnceLock::new();
    static CTRL_STATE: OnceLock<Arc<ServiceCtrlState>> = OnceLock::new();

    /// Runs the binary as a `SERVICE_WIN32_OWN_PROCESS` Windows Service via SCM.
    pub fn run_windows_service(params: ServiceLaunchParams) -> Result<()> {
        let service_name = params.service_name.clone();
        if SERVICE_PARAMS.set(params).is_err() {
            bail!("Windows service dispatcher may only be started once per process");
        }

        let mut service_name_wide: Vec<u16> = OsStr::new(&service_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(service_name_wide.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];

        // SAFETY: `table` is NULL-sentinel-terminated and `service_name_wide` outlives
        // `StartServiceCtrlDispatcherW`, which blocks until the service finishes.
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
            .context("StartServiceCtrlDispatcherW failed (must be started by Windows SCM)")?;
        Ok(())
    }

    fn report_service_status(
        handle: SERVICE_STATUS_HANDLE,
        state: SERVICE_STATUS_CURRENT_STATE,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        wait_hint_ms: u32,
        checkpoint: u32,
    ) {
        if handle.is_invalid() || handle.0.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: service_specific_exit_code,
            dwCheckPoint: checkpoint,
            dwWaitHint: wait_hint_ms,
        };
        // SAFETY: `handle` was returned by `RegisterServiceCtrlHandlerExW` and `status` is initialized.
        if let Err(err) = unsafe { SetServiceStatus(handle, &status) } {
            warn!(error = %err, "SetServiceStatus failed");
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(ctrl) = CTRL_STATE.get() {
                    let raw = ctrl.status_handle.load(Ordering::Acquire);
                    if raw != 0 {
                        report_service_status(
                            SERVICE_STATUS_HANDLE(raw as *mut c_void),
                            SERVICE_STOP_PENDING,
                            0,
                            NO_ERROR.0,
                            0,
                            15_000,
                            1,
                        );
                    }
                    let _ = ctrl.stop_tx.send(true);
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => ERROR_CALL_NOT_IMPLEMENTED.0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let Some(params) = SERVICE_PARAMS.get().cloned() else {
            return;
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let ctrl_state = Arc::new(ServiceCtrlState {
            status_handle: AtomicUsize::new(0),
            stop_tx,
        });
        let _ = CTRL_STATE.set(Arc::clone(&ctrl_state));

        let name_wide: Vec<u16> = OsStr::new(&params.service_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `name_wide` is NUL-terminated UTF-16 and `service_ctrl_handler` is a valid
        // `LPHANDLER_FUNCTION_EX` matching Windows SCM calling convention.
        let status_handle = match unsafe {
            RegisterServiceCtrlHandlerExW(
                PCWSTR(name_wide.as_ptr()),
                Some(service_ctrl_handler),
                None,
            )
        } {
            Ok(h) => h,
            Err(err) => {
                error!(error = %err, "RegisterServiceCtrlHandlerExW failed");
                return;
            }
        };

        ctrl_state
            .status_handle
            .store(status_handle.0 as usize, Ordering::Release);
        report_service_status(
            status_handle,
            SERVICE_START_PENDING,
            0,
            NO_ERROR.0,
            0,
            10_000,
            1,
        );

        let run_result = execute_service_lifecycle(&params, status_handle, stop_rx);
        let (exit_code, spec_code) = match run_result {
            Ok(()) => (NO_ERROR.0, 0),
            Err(err) => {
                error!(error = %format!("{err:#}"), "Windows service failed");
                (ERROR_SERVICE_SPECIFIC_ERROR, 1)
            }
        };

        report_service_status(
            status_handle,
            SERVICE_STOPPED,
            0,
            exit_code,
            spec_code,
            0,
            0,
        );
    }

    fn execute_service_lifecycle(
        params: &ServiceLaunchParams,
        status_handle: SERVICE_STATUS_HANDLE,
        stop_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("failed to initialize Tokio runtime for service")?;

        let serve_res: Result<()> = rt.block_on(async {
            let runtime = Arc::new(ServiceRuntime::new(
                params.initial_config.clone(),
                ServiceMode::Service,
            )?);

            let pipe_server = PipeServer::bind(
                Arc::clone(&runtime),
                PipeServerConfig {
                    pipe_name: params.pipe_name.clone(),
                    allowed_sid: params.allowed_sid.clone(),
                    exit_on_disconnect: false,
                    disconnect_grace: Duration::from_secs(2),
                },
            )?;

            report_service_status(
                status_handle,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                NO_ERROR.0,
                0,
                0,
                0,
            );
            info!(
                service = %params.service_name,
                pipe = %params.pipe_name,
                "Easy-Proxy Windows service running"
            );

            let res = pipe_server.serve(stop_rx).await;

            // Guarantee Engine + WinDivert handles are stopped before reporting SERVICE_STOPPED.
            if let Err(err) = runtime.stop_engine().await {
                warn!(error = %err, "engine.stop() during service shutdown returned error");
            }

            res.map_err(Into::into)
        });

        drop(rt);
        serve_res
    }

    /// Runs the pipe server in foreground (`--helper` or `--standalone`) until `Shutdown`,
    /// `--exit-on-disconnect`, or Ctrl+C.
    pub async fn run_foreground_server(
        mode: ServiceMode,
        pipe_name: String,
        allowed_sid: Option<String>,
        exit_on_disconnect: bool,
        initial_config: Config,
    ) -> Result<()> {
        let runtime = Arc::new(ServiceRuntime::new(initial_config, mode)?);
        let pipe_server = PipeServer::bind(
            Arc::clone(&runtime),
            PipeServerConfig {
                pipe_name: pipe_name.clone(),
                allowed_sid,
                exit_on_disconnect,
                disconnect_grace: Duration::from_secs(2),
            },
        )?;

        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("Ctrl+C received, stopping easy-proxy-service...");
                let _ = stop_tx.send(true);
            }
        });

        info!(?mode, pipe = %pipe_name, exit_on_disconnect, "foreground pipe server listening");
        let res = pipe_server.serve(stop_rx).await;
        let _ = runtime.stop_engine().await;
        res.map_err(Into::into)
    }
}

#[cfg(windows)]
pub use win::{read_hklm_allowed_user_sid, run_foreground_server, run_windows_service};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cli_sid_and_rejects_invalid_sid() {
        let valid = "S-1-5-21-100-200-300-1001";
        assert_eq!(
            resolve_effective_allowed_sid(Some(valid), ServiceMode::Helper).unwrap(),
            Some(valid.to_string())
        );
        assert!(
            resolve_effective_allowed_sid(Some("S-1-5-18)(A;;GA;;;WD"), ServiceMode::Service)
                .is_err()
        );
        assert_eq!(
            resolve_effective_allowed_sid(None, ServiceMode::Standalone).unwrap(),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn registry_lookup_handles_missing_key_gracefully() {
        // Should never panic regardless of whether HKLM\Software\Easy-Proxy is installed.
        let res = read_hklm_allowed_user_sid();
        if let Some(sid) = res {
            assert!(validate_sid_str(&sid).is_ok());
        }
    }

    #[cfg(windows)]
    #[test]
    fn service_runtime_and_pipe_bind_succeed_inside_fresh_tokio_runtime() {
        use std::sync::Arc;
        use std::time::Duration;
        use uuid::Uuid;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (runtime, _mock) =
                crate::runtime::ServiceRuntime::with_mock(Config::default(), ServiceMode::Service)
                    .unwrap();
            let runtime = Arc::new(runtime);
            let pipe_name = format!(r"\\.\pipe\EasyProxyWinSvcTest_{}", Uuid::new_v4());
            let allowed_sid = crate::pipe::current_user_sid_string().unwrap();

            let _server = crate::pipe::PipeServer::bind(
                runtime,
                crate::pipe::PipeServerConfig {
                    pipe_name,
                    allowed_sid: Some(allowed_sid),
                    exit_on_disconnect: false,
                    disconnect_grace: Duration::from_secs(2),
                },
            )
            .expect("PipeServer::bind must succeed inside execute_service_lifecycle runtime");
        });
    }
}
