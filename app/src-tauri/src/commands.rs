//! Tauri IPC command handlers (Section 11).
//!
//! Every handler validates webview inputs strictly, never logs secrets, and delegates
//! business logic to `pb-core`, `pb-proxy`, `pb-procinfo`, and `pb-relay::Engine`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pb_core::{
    normalize_exe_path, AppEntry, Config, EngineStatus, Proxy, ProxyHealth, ProxyKind, Target,
};
use pb_procinfo::{
    extract_exe_icon_data_url, is_elevated, list_grouped_processes, resolve_exe_display_name,
    ProcessEntry,
};
use pb_proxy::{
    parse_proxy_url, test_proxy as run_proxy_health_check, ProxyCredentials, ProxyEndpoint,
};
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri_plugin_dialog::DialogExt;
use tracing::{info, warn};
use uuid::Uuid;

use crate::credentials::credential_key_for_proxy;
use crate::state::AppState;

/// Structured error returned to the frontend with a stable machine-readable code.
#[derive(Debug, Clone, Serialize)]
pub struct CommandError {
    pub code: String,
    pub message: String,
}

impl CommandError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl From<anyhow::Error> for CommandError {
    fn from(err: anyhow::Error) -> Self {
        let msg = err.to_string();
        let code = classify_error_code(&msg);
        Self { code, message: msg }
    }
}

fn classify_error_code(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("windivert.dll") || lower.contains("windivert") || lower.contains("driver") {
        if lower.contains("access is denied")
            || lower.contains("error 5")
            || lower.contains("elevat")
        {
            return "NOT_ELEVATED".to_string();
        }
        return "DRIVER_LOAD_FAILED".to_string();
    }
    if lower.contains("cidr") {
        return "INVALID_CIDR".to_string();
    }
    "INTERNAL_ERROR".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapInfo {
    pub config: Config,
    pub status: EngineStatus,
    pub elevated: bool,
    pub config_path: String,
    pub recovery_notice: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyInput {
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    /// `None` means keep existing password on update; `Some("")` clears password; `Some(pw)` updates Credential Manager.
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteProxyMode {
    RemoveEdges,
    BlockApps,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedProxyInfo {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub suggested_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AddAppInput {
    pub exe_path: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppPositionUpdate {
    pub app_id: Uuid,
    pub x: f32,
    pub y: f32,
}

fn validate_proxy_input(input: &ProxyInput) -> Result<(), CommandError> {
    let name = input.name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(CommandError::new(
            "INVALID_PROXY_NAME",
            "Proxy name must be between 1 and 120 characters.",
        ));
    }
    let host = input.host.trim();
    if host.is_empty() || host.len() > 255 || host.chars().any(char::is_whitespace) {
        return Err(CommandError::new(
            "INVALID_PROXY_HOST",
            "Proxy host is required and cannot contain whitespace.",
        ));
    }
    if input.port == 0 {
        return Err(CommandError::new(
            "INVALID_PROXY_PORT",
            "Proxy port must be between 1 and 65535.",
        ));
    }
    Ok(())
}

fn validate_exe_path(exe_path: &str) -> Result<String, CommandError> {
    let trimmed = exe_path.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(CommandError::new(
            "INVALID_EXE_PATH",
            "Executable path is empty or too long.",
        ));
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Err(CommandError::new(
            "INVALID_EXE_EXTENSION",
            "Only Windows executable (.exe) files can be added.",
        ));
    }
    Ok(trimmed.to_string())
}

#[tauri::command]
pub fn get_bootstrap(state: State<'_, Arc<AppState>>) -> BootstrapInfo {
    BootstrapInfo {
        config: (*state.engine.current_config()).clone(),
        status: state.engine.status(),
        elevated: is_elevated(),
        config_path: state.config_path.display().to_string(),
        recovery_notice: state.recovery_notice.clone(),
    }
}

#[tauri::command]
pub fn get_config(state: State<'_, Arc<AppState>>) -> Config {
    (*state.engine.current_config()).clone()
}

#[tauri::command]
pub fn save_config(
    state: State<'_, Arc<AppState>>,
    config: Config,
) -> Result<Config, CommandError> {
    state.replace_config(config).map_err(CommandError::from)
}

#[tauri::command]
pub async fn list_processes(include_system: bool) -> Result<Vec<ProcessEntry>, CommandError> {
    tokio::task::spawn_blocking(move || list_grouped_processes(include_system))
        .await
        .map_err(|e| CommandError::new("PROCESS_LIST_FAILED", e.to_string()))
}

#[tauri::command]
pub async fn get_icon(exe_path: String) -> Result<Option<String>, CommandError> {
    let trimmed = exe_path.trim().to_string();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Ok(None);
    }
    tokio::task::spawn_blocking(move || extract_exe_icon_data_url(&trimmed))
        .await
        .map_err(|e| CommandError::new("ICON_EXTRACT_FAILED", e.to_string()))
}

#[tauri::command]
pub async fn pick_executable(app: tauri::AppHandle) -> Result<Option<String>, CommandError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .add_filter("Executable", &["exe"])
        .pick_file(move |file_path| {
            let resolved = file_path
                .and_then(|fp| fp.into_path().ok())
                .map(|p| p.to_string_lossy().to_string());
            let _ = tx.send(resolved);
        });
    rx.await
        .map_err(|e| CommandError::new("DIALOG_CANCELLED", e.to_string()))
}

#[tauri::command]
pub fn import_proxy_url(url: String) -> Result<ParsedProxyInfo, CommandError> {
    let parsed =
        parse_proxy_url(&url).map_err(|e| CommandError::new("INVALID_PROXY_URL", e.to_string()))?;
    let proto = match parsed.kind {
        ProxyKind::Socks5 => "SOCKS5",
        ProxyKind::Http => "HTTP",
    };
    let suggested_name = format!("{proto} {}:{}", parsed.host, parsed.port);
    let (username, password) = match parsed.credentials {
        Some(c) => (Some(c.username), Some(c.password)),
        None => (None, None),
    };
    Ok(ParsedProxyInfo {
        kind: parsed.kind,
        host: parsed.host,
        port: parsed.port,
        username,
        password,
        suggested_name,
    })
}

#[tauri::command]
pub fn add_proxy(
    state: State<'_, Arc<AppState>>,
    input: ProxyInput,
) -> Result<Config, CommandError> {
    validate_proxy_input(&input)?;
    let id = Uuid::new_v4();
    let username = input
        .username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let credential_key = match input.password.as_deref() {
        Some(pw) if !pw.is_empty() => {
            let key = credential_key_for_proxy(id);
            state
                .credentials
                .set_password(&key, pw)
                .map_err(|e| CommandError::new("CREDENTIAL_STORE_ERROR", e.to_string()))?;
            Some(key)
        }
        _ => None,
    };

    let proxy = Proxy {
        id,
        name: input.name.trim().to_string(),
        kind: input.kind,
        host: input.host.trim().to_string(),
        port: input.port,
        username,
        credential_key,
    };

    let cfg = state.update_config(|c| {
        c.proxies.push(proxy);
        Ok(())
    })?;
    info!(proxy_id = %id, "added proxy");
    Ok(cfg)
}

#[tauri::command]
pub fn update_proxy(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
    input: ProxyInput,
) -> Result<Config, CommandError> {
    validate_proxy_input(&input)?;
    let username = input
        .username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let cred_store = &state.credentials;
    let cfg = state.update_config(|c| {
        let Some(existing) = c.proxies.iter_mut().find(|p| p.id == id) else {
            anyhow::bail!("proxy {id} not found");
        };
        existing.name = input.name.trim().to_string();
        existing.kind = input.kind;
        existing.host = input.host.trim().to_string();
        existing.port = input.port;
        existing.username = username;

        if let Some(pw) = input.password.as_deref() {
            let key = existing
                .credential_key
                .clone()
                .unwrap_or_else(|| credential_key_for_proxy(id));
            if pw.is_empty() {
                cred_store.delete_password(&key);
                existing.credential_key = None;
            } else {
                cred_store.set_password(&key, pw)?;
                existing.credential_key = Some(key);
            }
        }
        Ok(())
    })?;
    info!(proxy_id = %id, "updated proxy");
    Ok(cfg)
}

#[tauri::command]
pub fn delete_proxy(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
    mode: DeleteProxyMode,
) -> Result<Config, CommandError> {
    let mut removed_cred_key = None;
    let cfg = state.update_config(|c| {
        if let Some(pos) = c.proxies.iter().position(|p| p.id == id) {
            let removed = c.proxies.remove(pos);
            removed_cred_key = removed.credential_key;
        }
        let replacement = match mode {
            DeleteProxyMode::RemoveEdges => Target::Direct,
            DeleteProxyMode::BlockApps => Target::Block,
        };
        for app in &mut c.apps {
            if app.target == Target::Proxy(id) {
                app.target = replacement;
            }
        }
        Ok(())
    })?;

    if let Some(key) = removed_cred_key {
        state.credentials.delete_password(&key);
    }
    info!(proxy_id = %id, "deleted proxy");
    Ok(cfg)
}

#[tauri::command]
pub async fn test_proxy(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
) -> Result<ProxyHealth, CommandError> {
    Ok(state.engine.test_proxy(id).await)
}

#[tauri::command]
pub async fn test_proxy_draft(
    state: State<'_, Arc<AppState>>,
    input: ProxyInput,
    existing_proxy_id: Option<Uuid>,
) -> Result<ProxyHealth, CommandError> {
    validate_proxy_input(&input)?;
    let cfg = state.engine.current_config();
    let username = input
        .username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let credentials = username.map(|u| {
        let password = match input.password.as_deref() {
            Some(pw) => pw.to_string(),
            None => existing_proxy_id
                .and_then(|id| cfg.proxies.iter().find(|p| p.id == id))
                .and_then(|p| p.credential_key.as_deref())
                .and_then(|k| {
                    use pb_relay::CredentialStore;
                    state.credentials.get_password(k)
                })
                .unwrap_or_default(),
        };
        ProxyCredentials {
            username: u,
            password,
        }
    });

    let ep = ProxyEndpoint {
        kind: input.kind,
        host: input.host.trim().to_string(),
        port: input.port,
        credentials,
    };
    Ok(run_proxy_health_check(&ep, &cfg.settings.test_url, Duration::from_secs(10)).await)
}

#[tauri::command]
pub fn add_app(
    state: State<'_, Arc<AppState>>,
    exe_path: String,
    display_name: Option<String>,
) -> Result<Config, CommandError> {
    add_apps(
        state,
        vec![AddAppInput {
            exe_path,
            display_name,
        }],
    )
}

#[tauri::command]
pub fn add_apps(
    state: State<'_, Arc<AppState>>,
    entries: Vec<AddAppInput>,
) -> Result<Config, CommandError> {
    if entries.is_empty() {
        return Ok((*state.engine.current_config()).clone());
    }
    let mut validated = Vec::with_capacity(entries.len());
    for entry in entries {
        let clean_path = validate_exe_path(&entry.exe_path)?;
        let display = entry
            .display_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| resolve_exe_display_name(&clean_path));
        validated.push((clean_path, display));
    }

    let cfg = state.update_config(|c| {
        for (clean_path, display) in validated {
            let norm = normalize_exe_path(&clean_path);
            let exists = c
                .apps
                .iter()
                .any(|a| normalize_exe_path(&a.exe_path) == norm);
            if !exists {
                let idx = c.apps.len() as f32;
                c.apps.push(AppEntry {
                    id: Uuid::new_v4(),
                    exe_path: clean_path,
                    display_name: display,
                    include_children: true,
                    target: Target::Direct,
                    canvas: Some((40.0, 40.0 + idx * 108.0)),
                });
            }
        }
        Ok(())
    })?;
    Ok(cfg)
}

#[tauri::command]
pub fn remove_app(state: State<'_, Arc<AppState>>, app_id: Uuid) -> Result<Config, CommandError> {
    let cfg = state.update_config(|c| {
        c.apps.retain(|a| a.id != app_id);
        Ok(())
    })?;
    Ok(cfg)
}

#[tauri::command]
pub fn set_app_target(
    state: State<'_, Arc<AppState>>,
    app_id: Uuid,
    target: Target,
) -> Result<Config, CommandError> {
    let cfg = state.update_config(|c| {
        if let Target::Proxy(pid) = target {
            if !c.proxies.iter().any(|p| p.id == pid) {
                anyhow::bail!("target proxy {pid} does not exist");
            }
        }
        let Some(app) = c.apps.iter_mut().find(|a| a.id == app_id) else {
            anyhow::bail!("app {app_id} not found");
        };
        app.target = target;
        Ok(())
    })?;
    Ok(cfg)
}

#[tauri::command]
pub fn set_app_children(
    state: State<'_, Arc<AppState>>,
    app_id: Uuid,
    include_children: bool,
) -> Result<Config, CommandError> {
    let cfg = state.update_config(|c| {
        let Some(app) = c.apps.iter_mut().find(|a| a.id == app_id) else {
            anyhow::bail!("app {app_id} not found");
        };
        app.include_children = include_children;
        Ok(())
    })?;
    Ok(cfg)
}

#[tauri::command]
pub fn set_app_positions(
    state: State<'_, Arc<AppState>>,
    positions: Vec<AppPositionUpdate>,
) -> Result<Config, CommandError> {
    let cfg = state.update_config(|c| {
        for pos in positions {
            if pos.x.is_finite() && pos.y.is_finite() {
                if let Some(app) = c.apps.iter_mut().find(|a| a.id == pos.app_id) {
                    app.canvas = Some((pos.x, pos.y));
                }
            }
        }
        Ok(())
    })?;
    Ok(cfg)
}

#[tauri::command]
pub async fn engine_start(state: State<'_, Arc<AppState>>) -> Result<EngineStatus, CommandError> {
    if !is_elevated() {
        return Err(CommandError::new(
            "NOT_ELEVATED",
            "Administrator privileges are required to start packet interception.",
        ));
    }
    state.start_engine().await.map_err(CommandError::from)
}

#[tauri::command]
pub async fn engine_stop(state: State<'_, Arc<AppState>>) -> Result<EngineStatus, CommandError> {
    state.stop_engine().await.map_err(CommandError::from)
}

#[tauri::command]
pub fn engine_status(state: State<'_, Arc<AppState>>) -> EngineStatus {
    state.engine.status()
}

#[tauri::command]
pub fn check_is_elevated() -> bool {
    is_elevated()
}

#[tauri::command]
pub fn restart_as_admin(app: tauri::AppHandle) -> Result<(), CommandError> {
    let exe =
        std::env::current_exe().map_err(|e| CommandError::new("RELAUNCH_FAILED", e.to_string()))?;
    relaunch_elevated(&exe)?;
    app.exit(0);
    Ok(())
}

#[cfg(windows)]
fn relaunch_elevated(exe: &Path) -> Result<(), CommandError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `verb` and `file` are valid NUL-terminated UTF-16 strings.
    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (hinst.0 as usize) <= 32 {
        warn!(code = hinst.0 as usize, "ShellExecuteW(runas) failed");
        return Err(CommandError::new(
            "UAC_CANCELLED",
            "Could not restart with Administrator privileges.",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn relaunch_elevated(_exe: &Path) -> Result<(), CommandError> {
    Err(CommandError::new(
        "UNSUPPORTED_OS",
        "UAC elevation is only supported on Windows.",
    ))
}
