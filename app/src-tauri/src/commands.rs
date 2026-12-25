//! Tauri IPC command handlers (Section 11).
//!
//! Every handler validates webview inputs strictly, never logs secrets, and delegates
//! business logic to `pb-core`, `pb-proxy`, `pb-procinfo`, and `pb-relay::Engine`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pb_core::{
    clean_exe_path, normalize_exe_path, AppChildGroup, AppEntry, ChildRule, Config, ConfigError,
    EngineStatus, NetworkAdapterInfo, Proxy, ProxyHealth, ProxyKind, Target,
};
use pb_procinfo::{
    extract_exe_icon_data_url, is_elevated, list_grouped_processes,
    list_network_adapters as query_network_adapters, resolve_exe_display_name, ProcessEntry,
};
use pb_proxy::parse_proxy_url;
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri_plugin_dialog::DialogExt;
use tracing::{info, warn};
use uuid::Uuid;

use crate::credentials::{credential_key_for_hotspot, credential_key_for_proxy};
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

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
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
    if lower.contains("child rule") && lower.contains("not found") {
        return "CHILD_RULE_NOT_FOUND".to_string();
    }
    if lower.contains("app ") && lower.contains("not found") {
        return "APP_NOT_FOUND".to_string();
    }
    if lower.contains("proxy") && (lower.contains("not found") || lower.contains("does not exist"))
    {
        return "PROXY_NOT_FOUND".to_string();
    }
    if lower.contains("cannot target the parent executable") {
        return "INVALID_EXE_PATH".to_string();
    }
    "INTERNAL_ERROR".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapInfo {
    pub app_version: String,
    pub config: Config,
    pub status: EngineStatus,
    pub elevated: bool,
    pub service_connected: bool,
    pub service_mode: Option<String>,
    pub config_path: String,
    pub recovery_notice: Option<String>,
    pub logs_dir: String,
    pub autostart_enabled: bool,
    pub proxy_health: HashMap<Uuid, ProxyHealth>,
    pub network_adapters: Vec<NetworkAdapterInfo>,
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
    #[serde(default)]
    pub adapter_id: Option<String>,
    #[serde(default)]
    pub upstream_proxy_id: Option<Uuid>,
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

fn is_valid_rooted_windows_path(cleaned: &str) -> bool {
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return !cleaned[2..].contains(':');
    }
    if let Some(rest) = cleaned.strip_prefix(r"\\") {
        if rest.starts_with('\\') || rest.contains(':') {
            return false;
        }
        let mut parts = rest.split('\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        return !server.is_empty() && !share.is_empty() && !tail.is_empty();
    }
    false
}

fn validate_exe_path(exe_path: &str) -> Result<String, CommandError> {
    let trimmed = exe_path.trim().trim_matches('"');
    let cleaned = clean_exe_path(trimmed);
    if cleaned.is_empty() || cleaned.len() > 1024 {
        return Err(CommandError::new(
            "INVALID_EXE_PATH",
            "Executable path is empty or too long.",
        ));
    }
    if cleaned
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(CommandError::new(
            "INVALID_EXE_PATH",
            "Executable path contains invalid characters.",
        ));
    }
    if cleaned.contains('\\') {
        if !is_valid_rooted_windows_path(&cleaned) {
            return Err(CommandError::new(
                "INVALID_EXE_PATH",
                "Executable path must be a rooted Windows path or a plain .exe filename.",
            ));
        }
    } else if cleaned.contains(':') {
        return Err(CommandError::new(
            "INVALID_EXE_PATH",
            "Executable basename cannot contain ':'.",
        ));
    }
    let file_name = cleaned.rsplit('\\').next().unwrap_or(&cleaned);
    if !file_name.to_ascii_lowercase().ends_with(".exe") {
        return Err(CommandError::new(
            "INVALID_EXE_EXTENSION",
            "Only Windows executable (.exe) files can be added.",
        ));
    }
    if file_name.len() <= 4 {
        return Err(CommandError::new(
            "INVALID_EXE_PATH",
            "Executable filename cannot be empty before .exe.",
        ));
    }
    Ok(cleaned)
}

fn validate_target_proxy(c: &Config, target: &Target) -> anyhow::Result<()> {
    match target {
        Target::Proxy(pid) => {
            if !c.proxies.iter().any(|p| p.id == *pid) {
                anyhow::bail!("target proxy {pid} does not exist");
            }
        }
        Target::Adapter(adapter_id) => {
            if adapter_id.trim().is_empty() {
                anyhow::bail!("target network adapter id cannot be empty");
            }
        }
        Target::Direct | Target::Block => {}
    }
    Ok(())
}

async fn build_bootstrap_info(state: &AppState) -> Result<BootstrapInfo, CommandError> {
    let autostart_enabled = tokio::task::spawn_blocking(crate::autostart::is_enabled)
        .await
        .unwrap_or(false);
    let network_adapters = tokio::task::spawn_blocking(query_network_adapters)
        .await
        .unwrap_or_default();
    Ok(BootstrapInfo {
        app_version: crate::state::APP_VERSION.to_string(),
        config: (*state.current_config()).clone(),
        status: state.status(),
        elevated: is_elevated(),
        service_connected: state.is_service_connected(),
        service_mode: state.service_mode_string(),
        config_path: state.config_path.display().to_string(),
        recovery_notice: state.recovery_notice.clone(),
        logs_dir: crate::logging::resolve_logs_dir().display().to_string(),
        autostart_enabled,
        proxy_health: state.proxy_health_map(),
        network_adapters,
    })
}

#[tauri::command]
pub async fn list_network_adapters() -> Result<Vec<NetworkAdapterInfo>, CommandError> {
    tokio::task::spawn_blocking(query_network_adapters)
        .await
        .map_err(|e| CommandError::new("INTERNAL_ERROR", e.to_string()))
}

#[tauri::command]
pub async fn get_bootstrap(state: State<'_, Arc<AppState>>) -> Result<BootstrapInfo, CommandError> {
    build_bootstrap_info(&state).await
}

#[tauri::command]
pub fn get_config(state: State<'_, Arc<AppState>>) -> Config {
    (*state.current_config()).clone()
}

#[tauri::command]
pub async fn save_config(
    state: State<'_, Arc<AppState>>,
    config: Config,
) -> Result<Config, CommandError> {
    state
        .replace_config(config)
        .await
        .map_err(CommandError::from)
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
pub async fn add_proxy(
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

    let upstream_proxy_id = input.upstream_proxy_id;
    let adapter_id = if upstream_proxy_id.is_some() {
        // Per chain semantics, only the first-dialed hop (upstream_proxy_id == None) binds to a local NIC.
        None
    } else {
        input
            .adapter_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let proxy = Proxy {
        id,
        name: input.name.trim().to_string(),
        kind: input.kind,
        host: input.host.trim().to_string(),
        port: input.port,
        username,
        credential_key,
        adapter_id,
        upstream_proxy_id,
        dns_server_id: None,
    };

    let cfg = state
        .update_config(|c| {
            c.proxies.push(proxy);
            c.validate()?;
            Ok(())
        })
        .await?;
    info!(proxy_id = %id, "added proxy");
    Ok(cfg)
}

#[tauri::command]
pub async fn update_proxy(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
    input: ProxyInput,
) -> Result<Config, CommandError> {
    validate_proxy_input(&input)?;
    let username = input
        .username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let upstream_proxy_id = input.upstream_proxy_id;
    let adapter_id = if upstream_proxy_id.is_some() {
        None
    } else {
        input
            .adapter_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let cred_store = Arc::clone(&state.credentials);
    let cfg = state
        .update_config(|c| {
            let Some(existing) = c.proxies.iter_mut().find(|p| p.id == id) else {
                anyhow::bail!("proxy {id} not found");
            };
            existing.name = input.name.trim().to_string();
            existing.kind = input.kind;
            existing.host = input.host.trim().to_string();
            existing.port = input.port;
            existing.username = username.clone();
            existing.adapter_id = adapter_id.clone();
            existing.upstream_proxy_id = upstream_proxy_id;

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
            c.validate()?;
            Ok(())
        })
        .await?;
    info!(proxy_id = %id, "updated proxy");
    Ok(cfg)
}

fn apply_delete_proxy(c: &mut Config, id: Uuid, mode: DeleteProxyMode) -> Option<String> {
    let mut removed_cred_key = None;
    if let Some(pos) = c.proxies.iter().position(|p| p.id == id) {
        let removed = c.proxies.remove(pos);
        removed_cred_key = removed.credential_key;
    }
    // Detach any downstream proxies that chained through the removed proxy.
    for proxy in &mut c.proxies {
        if proxy.upstream_proxy_id == Some(id) {
            proxy.upstream_proxy_id = None;
        }
    }
    let replacement = match mode {
        DeleteProxyMode::RemoveEdges => Target::Direct,
        DeleteProxyMode::BlockApps => Target::Block,
    };
    for app in &mut c.apps {
        if app.target == Target::Proxy(id) {
            app.target = replacement.clone();
        }
        for rule in &mut app.child_rules {
            if rule.target == Target::Proxy(id) {
                rule.target = replacement.clone();
            }
        }
    }
    if c.settings.default_target == Target::Proxy(id) {
        c.settings.default_target = replacement.clone();
    }
    for dns in &mut c.dns_servers {
        if dns.route_via == Target::Proxy(id) {
            dns.route_via = replacement.clone();
        }
    }
    removed_cred_key
}

fn apply_set_proxy_adapter(
    c: &mut Config,
    proxy_id: Uuid,
    adapter_id: Option<String>,
) -> anyhow::Result<()> {
    let Some(existing) = c.proxies.iter_mut().find(|p| p.id == proxy_id) else {
        anyhow::bail!("proxy {proxy_id} not found");
    };
    let cleaned = adapter_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    existing.adapter_id = cleaned;
    if existing.adapter_id.is_some() {
        // Wiring a proxy directly to a local NIC makes it a root hop.
        existing.upstream_proxy_id = None;
    }
    Ok(())
}

fn apply_set_proxy_upstream(
    c: &mut Config,
    proxy_id: Uuid,
    upstream_proxy_id: Option<Uuid>,
) -> anyhow::Result<()> {
    if !c.proxies.iter().any(|p| p.id == proxy_id) {
        anyhow::bail!("proxy {proxy_id} not found");
    }
    if let Some(up_id) = upstream_proxy_id {
        if !c.proxies.iter().any(|p| p.id == up_id) {
            anyhow::bail!("upstream proxy {up_id} not found");
        }
    }
    if let Some(existing) = c.proxies.iter_mut().find(|p| p.id == proxy_id) {
        existing.upstream_proxy_id = upstream_proxy_id;
        if upstream_proxy_id.is_some() {
            // Only the first-dialed hop binds directly to a local NIC.
            existing.adapter_id = None;
        }
    }
    c.validate()?;
    Ok(())
}

#[tauri::command]
pub async fn set_proxy_upstream(
    state: State<'_, Arc<AppState>>,
    proxy_id: Uuid,
    upstream_proxy_id: Option<Uuid>,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| apply_set_proxy_upstream(c, proxy_id, upstream_proxy_id))
        .await?;
    info!(%proxy_id, upstream_proxy_id = ?upstream_proxy_id, "updated proxy upstream chain hop");
    Ok(cfg)
}

#[tauri::command]
pub async fn set_proxy_adapter(
    state: State<'_, Arc<AppState>>,
    proxy_id: Uuid,
    adapter_id: Option<String>,
) -> Result<Config, CommandError> {
    let cleaned = adapter_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg = state
        .update_config(|c| apply_set_proxy_adapter(c, proxy_id, cleaned.clone()))
        .await?;
    info!(%proxy_id, adapter_id = ?cleaned, "updated proxy outbound adapter");
    Ok(cfg)
}

#[tauri::command]
pub async fn delete_proxy(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
    mode: DeleteProxyMode,
) -> Result<Config, CommandError> {
    let mut removed_cred_key = None;
    let cfg = state
        .update_config(|c| {
            removed_cred_key = apply_delete_proxy(c, id, mode);
            Ok(())
        })
        .await?;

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
    Ok(state.test_proxy(id).await)
}

#[tauri::command]
pub fn get_proxy_health_map(state: State<'_, Arc<AppState>>) -> HashMap<Uuid, ProxyHealth> {
    state.proxy_health_map()
}

#[tauri::command]
pub async fn test_all_proxies(
    state: State<'_, Arc<AppState>>,
) -> Result<HashMap<Uuid, ProxyHealth>, CommandError> {
    Ok(Arc::clone(&state).test_all_proxies().await)
}

#[tauri::command]
pub async fn test_proxy_draft(
    state: State<'_, Arc<AppState>>,
    input: ProxyInput,
    existing_proxy_id: Option<Uuid>,
) -> Result<ProxyHealth, CommandError> {
    validate_proxy_input(&input)?;
    let cfg = state.current_config();
    let username = input
        .username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    let password = if username.is_some() {
        Some(match input.password.as_deref() {
            Some(pw) => pw.to_string(),
            None => existing_proxy_id
                .and_then(|id| cfg.proxies.iter().find(|p| p.id == id))
                .and_then(|p| p.credential_key.as_deref())
                .and_then(|k| {
                    use pb_relay::CredentialStore;
                    state.credentials.get_password(k)
                })
                .unwrap_or_default(),
        })
    } else {
        None
    };

    let adapter_id = input
        .adapter_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let draft_proxy = Proxy {
        id: existing_proxy_id.unwrap_or_else(Uuid::new_v4),
        name: input.name.trim().to_string(),
        kind: input.kind,
        host: input.host.trim().to_string(),
        port: input.port,
        username,
        credential_key: None,
        adapter_id,
        upstream_proxy_id: input.upstream_proxy_id,
        dns_server_id: None,
    };

    state
        .test_proxy_draft(draft_proxy, password, cfg.settings.test_url.clone())
        .await
}

#[tauri::command]
pub async fn add_app(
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
    .await
}

#[tauri::command]
pub async fn add_apps(
    state: State<'_, Arc<AppState>>,
    entries: Vec<AddAppInput>,
) -> Result<Config, CommandError> {
    if entries.is_empty() {
        return Ok((*state.current_config()).clone());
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

    let cfg = state
        .update_config(|c| {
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
                        canvas: Some((40.0, 176.0 + idx * 116.0)),
                        child_rules: Vec::new(),
                        dns_server_id: None,
                    });
                }
            }
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn remove_app(
    state: State<'_, Arc<AppState>>,
    app_id: Uuid,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            c.apps.retain(|a| a.id != app_id);
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_app_target(
    state: State<'_, Arc<AppState>>,
    app_id: Uuid,
    target: Target,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            validate_target_proxy(c, &target)?;
            let Some(app) = c.apps.iter_mut().find(|a| a.id == app_id) else {
                anyhow::bail!("app {app_id} not found");
            };
            app.target = target.clone();
            Ok(())
        })
        .await?;
    Ok(cfg)
}

fn apply_set_default_target(c: &mut Config, target: Target) -> anyhow::Result<()> {
    validate_target_proxy(c, &target)?;
    c.settings.default_target = target;
    Ok(())
}

#[tauri::command]
pub async fn set_default_target(
    state: State<'_, Arc<AppState>>,
    target: Target,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| apply_set_default_target(c, target.clone()))
        .await?;
    info!(?target, "updated default target");
    Ok(cfg)
}

#[tauri::command]
pub async fn set_app_children(
    state: State<'_, Arc<AppState>>,
    app_id: Uuid,
    include_children: bool,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            let Some(app) = c.apps.iter_mut().find(|a| a.id == app_id) else {
                anyhow::bail!("app {app_id} not found");
            };
            app.include_children = include_children;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn get_app_children_tree(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AppChildGroup>, CommandError> {
    Ok(state.get_children_tree().await)
}

fn apply_set_child_rule(
    c: &mut Config,
    parent_app_id: Uuid,
    clean_path: String,
    display_name: Option<String>,
    target: Target,
) -> anyhow::Result<()> {
    validate_target_proxy(c, &target)?;
    let Some(app) = c.apps.iter_mut().find(|a| a.id == parent_app_id) else {
        anyhow::bail!("app {parent_app_id} not found");
    };
    let norm = normalize_exe_path(&clean_path);
    if norm == normalize_exe_path(&app.exe_path) {
        anyhow::bail!("child rule cannot target the parent executable itself");
    }

    let trimmed_display = display_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(existing) = app
        .child_rules
        .iter_mut()
        .find(|r| normalize_exe_path(&r.exe_path) == norm)
    {
        existing.exe_path = clean_path;
        existing.target = target;
        if let Some(name) = trimmed_display {
            existing.display_name = name;
        }
    } else {
        let resolved_display =
            trimmed_display.unwrap_or_else(|| resolve_exe_display_name(&clean_path));
        app.child_rules.push(ChildRule {
            id: Uuid::new_v4(),
            exe_path: clean_path,
            display_name: resolved_display,
            target,
        });
    }
    Ok(())
}

#[tauri::command]
pub async fn set_child_rule(
    state: State<'_, Arc<AppState>>,
    parent_app_id: Uuid,
    exe_path: String,
    display_name: Option<String>,
    target: Target,
) -> Result<Config, CommandError> {
    let clean_path = validate_exe_path(&exe_path)?;
    let cfg = state
        .update_config(|c| {
            apply_set_child_rule(c, parent_app_id, clean_path, display_name, target.clone())
        })
        .await?;
    info!(%parent_app_id, ?target, "updated child rule");
    Ok(cfg)
}

fn apply_remove_child_rule(
    c: &mut Config,
    parent_app_id: Uuid,
    rule_id: Uuid,
) -> anyhow::Result<()> {
    let Some(app) = c.apps.iter_mut().find(|a| a.id == parent_app_id) else {
        anyhow::bail!("app {parent_app_id} not found");
    };
    let before = app.child_rules.len();
    app.child_rules.retain(|r| r.id != rule_id);
    if app.child_rules.len() == before {
        anyhow::bail!("child rule {rule_id} not found");
    }
    Ok(())
}

#[tauri::command]
pub async fn remove_child_rule(
    state: State<'_, Arc<AppState>>,
    parent_app_id: Uuid,
    rule_id: Uuid,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| apply_remove_child_rule(c, parent_app_id, rule_id))
        .await?;
    info!(%parent_app_id, %rule_id, "removed child rule");
    Ok(cfg)
}

#[tauri::command]
pub async fn set_app_positions(
    state: State<'_, Arc<AppState>>,
    positions: Vec<AppPositionUpdate>,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            for pos in positions {
                if pos.x.is_finite() && pos.y.is_finite() {
                    if let Some(app) = c.apps.iter_mut().find(|a| a.id == pos.app_id) {
                        app.canvas = Some((pos.x, pos.y));
                    }
                }
            }
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn engine_start(state: State<'_, Arc<AppState>>) -> Result<EngineStatus, CommandError> {
    if !state.can_control_engine() {
        return Err(CommandError::new(
            "NOT_ELEVATED",
            "Privileged service is not connected and Administrator privileges are required to start packet interception.",
        ));
    }
    state.start_engine().await
}

#[tauri::command]
pub async fn engine_stop(state: State<'_, Arc<AppState>>) -> Result<EngineStatus, CommandError> {
    state.stop_engine().await
}

#[tauri::command]
pub fn engine_status(state: State<'_, Arc<AppState>>) -> EngineStatus {
    state.status()
}

#[tauri::command]
pub fn check_is_elevated() -> bool {
    is_elevated()
}

#[tauri::command]
pub async fn start_privileged_service(
    state: State<'_, Arc<AppState>>,
) -> Result<BootstrapInfo, CommandError> {
    start_privileged_service_impl(&state).await?;
    build_bootstrap_info(&state).await
}

#[tauri::command]
pub fn restart_as_admin(app: tauri::AppHandle) -> Result<(), CommandError> {
    let exe =
        std::env::current_exe().map_err(|e| CommandError::new("RELAUNCH_FAILED", e.to_string()))?;
    launch_elevated_with_args(&exe, None, false)?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn check_for_update(
    state: State<'_, Arc<AppState>>,
) -> Result<pb_service::UpdateInfo, CommandError> {
    state.check_for_update().await
}

#[tauri::command]
pub async fn install_update(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    expected_version: Option<String>,
) -> Result<pb_service::UpdateInstallResult, CommandError> {
    let result = state.install_update(expected_version).await?;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        app.exit(0);
    });
    Ok(result)
}

#[tauri::command]
pub fn get_logs_dir() -> String {
    crate::logging::resolve_logs_dir().display().to_string()
}

#[tauri::command]
pub async fn open_logs_folder() -> Result<(), CommandError> {
    tokio::task::spawn_blocking(open_logs_folder_impl)
        .await
        .map_err(|e| CommandError::new("OPEN_LOGS_FAILED", e.to_string()))?
}

#[tauri::command]
pub async fn get_autostart_enabled() -> bool {
    tokio::task::spawn_blocking(crate::autostart::is_enabled)
        .await
        .unwrap_or(false)
}

#[tauri::command]
pub async fn set_autostart_enabled(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<Config, CommandError> {
    tokio::task::spawn_blocking(move || crate::autostart::set_enabled(enabled))
        .await
        .map_err(|e| CommandError::new("AUTOSTART_FAILED", e.to_string()))??;

    let cfg = state
        .update_config(|c| {
            c.settings.autostart_with_windows = enabled;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn export_config_dialog(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<bool, CommandError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .add_filter("Easy-Proxy Config", &["json"])
        .set_file_name("easy-proxy-config.json")
        .save_file(move |file_path| {
            let resolved = file_path.and_then(|fp| fp.into_path().ok());
            let _ = tx.send(resolved);
        });
    let Some(path) = rx
        .await
        .map_err(|e| CommandError::new("DIALOG_CANCELLED", e.to_string()))?
    else {
        return Ok(false);
    };

    let sanitized = state.current_config().export_sanitized();
    let json = serde_json::to_string_pretty(&sanitized)
        .map_err(|e| CommandError::new("CONFIG_EXPORT_FAILED", e.to_string()))?;

    tokio::task::spawn_blocking(move || {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, json.as_bytes())
    })
    .await
    .map_err(|e| CommandError::new("CONFIG_EXPORT_FAILED", e.to_string()))?
    .map_err(|e| CommandError::new("CONFIG_EXPORT_FAILED", e.to_string()))?;

    info!("exported sanitized configuration");
    Ok(true)
}

#[tauri::command]
pub async fn import_config_dialog(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<Option<Config>, CommandError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .add_filter("Easy-Proxy Config", &["json"])
        .pick_file(move |file_path| {
            let resolved = file_path.and_then(|fp| fp.into_path().ok());
            let _ = tx.send(resolved);
        });
    let Some(path) = rx
        .await
        .map_err(|e| CommandError::new("DIALOG_CANCELLED", e.to_string()))?
    else {
        return Ok(None);
    };

    let mut loaded = tokio::task::spawn_blocking(move || Config::load(&path))
        .await
        .map_err(|e| CommandError::new("CONFIG_IMPORT_FAILED", e.to_string()))?
        .map_err(map_config_error)?;

    loaded.strip_credential_keys();
    let saved = state
        .replace_config(loaded)
        .await
        .map_err(CommandError::from)?;
    info!(
        apps = saved.apps.len(),
        proxies = saved.proxies.len(),
        "imported configuration"
    );
    Ok(Some(saved))
}

#[tauri::command]
pub async fn ensure_firewall_rule(state: State<'_, Arc<AppState>>) -> Result<(), CommandError> {
    state.ensure_firewall_rule().await
}

fn map_config_error(err: ConfigError) -> CommandError {
    match &err {
        ConfigError::UnsupportedVersion { .. } => {
            CommandError::new("UNSUPPORTED_CONFIG_VERSION", err.to_string())
        }
        ConfigError::InvalidCidr { .. } => CommandError::new("INVALID_CIDR", err.to_string()),
        ConfigError::ProxyChainCycle { .. }
        | ConfigError::ProxyChainTooDeep { .. }
        | ConfigError::MissingUpstreamProxy { .. } => {
            CommandError::new("INVALID_PROXY_CHAIN", err.to_string())
        }
        ConfigError::InvalidDnsServer { .. }
        | ConfigError::MissingDnsServer { .. }
        | ConfigError::DnsBootstrapLoop { .. } => {
            CommandError::new("INVALID_DNS_CONFIG", err.to_string())
        }
        ConfigError::InvalidHotspotConfig(_) => {
            CommandError::new("INVALID_HOTSPOT_CONFIG", err.to_string())
        }
        ConfigError::Parse(_) => CommandError::new("INVALID_CONFIG_FILE", err.to_string()),
        ConfigError::Read { .. } | ConfigError::Write { .. } => {
            CommandError::new("CONFIG_IMPORT_FAILED", err.to_string())
        }
    }
}

#[cfg(windows)]
fn open_logs_folder_impl() -> Result<(), CommandError> {
    let dir = crate::logging::resolve_logs_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| CommandError::new("OPEN_LOGS_FAILED", e.to_string()))?;
    std::process::Command::new(crate::sysutil::explorer_exe())
        .arg(&dir)
        .spawn()
        .map_err(|e| CommandError::new("OPEN_LOGS_FAILED", e.to_string()))?;
    Ok(())
}

#[cfg(not(windows))]
fn open_logs_folder_impl() -> Result<(), CommandError> {
    Err(CommandError::new(
        "UNSUPPORTED_OS",
        "Opening logs folder in Explorer is only supported on Windows.",
    ))
}

#[cfg(windows)]
pub(crate) fn ensure_firewall_rule_impl() -> Result<(), CommandError> {
    use crate::sysutil::{current_exe_clean, hidden_command, output_text, run_capture};

    const FIREWALL_RULE_NAME: &str = "Easy-Proxy Local Relay";
    const LEGACY_FIREWALL_RULE_NAME: &str = "AppRoute Local Relay";

    if !is_elevated() {
        return Err(CommandError::new(
            "NOT_ELEVATED",
            "Administrator privileges are required to update Windows Firewall rules.",
        ));
    }

    let exe = current_exe_clean().map_err(|e| CommandError::new("FIREWALL_RULE_FAILED", e))?;

    // Delete any existing rule with the same name (or legacy name) so updates stay idempotent.
    for old_name in [FIREWALL_RULE_NAME, LEGACY_FIREWALL_RULE_NAME] {
        let mut del = hidden_command("netsh.exe");
        del.args(["advfirewall", "firewall", "delete", "rule"])
            .arg(format!("name={old_name}"));
        let _ = run_capture(del, "FIREWALL_RULE_FAILED");
    }

    let mut add = hidden_command("netsh.exe");
    add.args(["advfirewall", "firewall", "add", "rule"])
        .arg(format!("name={FIREWALL_RULE_NAME}"))
        .args(["dir=in", "action=allow", "protocol=TCP"])
        .arg(format!("program={exe}"))
        .args(["profile=any", "enable=yes"]);

    let out = run_capture(add, "FIREWALL_RULE_FAILED")?;
    if out.status.success() {
        info!("ensured Windows Firewall allow rule");
        Ok(())
    } else {
        let text = output_text(&out);
        let lower = text.to_ascii_lowercase();
        if lower.contains("requires elevation") || lower.contains("access is denied") {
            Err(CommandError::new(
                "NOT_ELEVATED",
                "Administrator privileges are required to update Windows Firewall rules.",
            ))
        } else {
            Err(CommandError::new(
                "FIREWALL_RULE_FAILED",
                format!("netsh failed: {text}"),
            ))
        }
    }
}

#[cfg(not(windows))]
fn ensure_firewall_rule_impl() -> Result<(), CommandError> {
    Err(CommandError::new(
        "UNSUPPORTED_OS",
        "Windows Firewall rules are only supported on Windows.",
    ))
}

#[cfg(windows)]
async fn start_privileged_service_impl(state: &Arc<AppState>) -> Result<(), CommandError> {
    use crate::state::map_client_error;
    use crate::sysutil::{hidden_command, output_text, run_capture};

    if state.is_service_connected() {
        return Ok(());
    }

    if let Ok(client) =
        pb_service::PipeClient::connect(pb_service::DEFAULT_PIPE_NAME, Duration::from_millis(350))
            .await
    {
        if state.attach_service_client(client).await.is_ok() {
            info!("reconnected to running EasyProxyService");
            return Ok(());
        }
    }

    let sc_started_or_running = tokio::task::spawn_blocking(|| {
        let mut cmd = hidden_command("sc.exe");
        cmd.args(["start", pb_service::DEFAULT_SERVICE_NAME]);
        match run_capture(cmd, "SERVICE_START_FAILED") {
            Ok(out) => {
                if out.status.success() {
                    return true;
                }
                let txt = output_text(&out).to_ascii_lowercase();
                txt.contains("already running")
                    || txt.contains("1056")
                    || txt.contains("start_pending")
            }
            Err(_) => false,
        }
    })
    .await
    .unwrap_or(false);

    if sc_started_or_running {
        if let Ok(client) =
            pb_service::PipeClient::connect(pb_service::DEFAULT_PIPE_NAME, Duration::from_secs(4))
                .await
        {
            state.attach_service_client(client).await?;
            info!("started and connected to EasyProxyService");
            return Ok(());
        }
    }

    let service_exe = find_service_binary()?;
    let allowed_sid = pb_service::current_user_sid_string()
        .map_err(|e| CommandError::new("SERVICE_START_FAILED", e.to_string()))?;
    let pipe_name = format!(r"\\.\pipe\EasyProxyHelper-{}", std::process::id());
    let args = format!(
        "--helper --pipe \"{pipe_name}\" --allowed-sid \"{allowed_sid}\" --exit-on-disconnect"
    );

    launch_elevated_with_args(&service_exe, Some(&args), true)?;

    let client = pb_service::PipeClient::connect(&pipe_name, Duration::from_secs(8))
        .await
        .map_err(map_client_error)?;
    state.attach_service_client(client).await?;
    info!(pipe = %pipe_name, "spawned and attached to elevated helper service");
    Ok(())
}

#[cfg(not(windows))]
async fn start_privileged_service_impl(_state: &Arc<AppState>) -> Result<(), CommandError> {
    Err(CommandError::new(
        "UNSUPPORTED_OS",
        "Privileged service is only supported on Windows.",
    ))
}

#[cfg(windows)]
fn find_service_binary() -> Result<PathBuf, CommandError> {
    let exe = std::env::current_exe()
        .map_err(|e| CommandError::new("SERVICE_BINARY_NOT_FOUND", e.to_string()))?;
    let exe_clean = PathBuf::from(clean_exe_path(&exe.to_string_lossy()));
    if let Some(dir) = exe_clean.parent() {
        let sibling = dir.join("easy-proxy-service.exe");
        if sibling.is_file() {
            return Ok(sibling);
        }
        #[cfg(debug_assertions)]
        if let Some(parent) = dir.parent() {
            let parent_sibling = parent.join("easy-proxy-service.exe");
            if parent_sibling.is_file() {
                return Ok(parent_sibling);
            }
        }
    }

    #[cfg(debug_assertions)]
    {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        for rel in [
            "../../target/debug/easy-proxy-service.exe",
            "../../target/release/easy-proxy-service.exe",
        ] {
            let candidate = manifest_dir.join(rel);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(CommandError::new(
        "SERVICE_BINARY_NOT_FOUND",
        "Could not locate easy-proxy-service.exe next to the application executable.",
    ))
}

#[cfg(windows)]
pub(crate) fn launch_elevated_with_args(
    exe: &Path,
    args: Option<&str>,
    hidden: bool,
) -> Result<(), CommandError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    let verb: Vec<u16> = OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params_wide: Option<Vec<u16>> = args.map(|a| {
        OsStr::new(a)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let dir_wide: Option<Vec<u16>> = exe.parent().map(|d| {
        d.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    let params_ptr = params_wide
        .as_ref()
        .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
    let dir_ptr = dir_wide
        .as_ref()
        .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
    let show_cmd = if hidden { SW_HIDE } else { SW_SHOWNORMAL };

    // SAFETY: `verb`, `file`, `params_ptr`, and `dir_ptr` are valid NUL-terminated UTF-16 strings (or NULL).
    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            params_ptr,
            dir_ptr,
            show_cmd,
        )
    };
    if (hinst.0 as usize) <= 32 {
        warn!(code = hinst.0 as usize, "ShellExecuteW(runas) failed");
        return Err(CommandError::new(
            "UAC_CANCELLED",
            "Administrator elevation prompt was cancelled or failed.",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn launch_elevated_with_args(
    _exe: &Path,
    _args: Option<&str>,
    _hidden: bool,
) -> Result<(), CommandError> {
    Err(CommandError::new(
        "UNSUPPORTED_OS",
        "UAC elevation is only supported on Windows.",
    ))
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsServerInput {
    pub name: String,
    pub kind: pb_core::DnsKind,
    pub endpoint: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub route_via: Target,
}

#[tauri::command]
pub async fn add_dns_server(
    state: State<'_, Arc<AppState>>,
    input: DnsServerInput,
) -> Result<Config, CommandError> {
    let server = pb_core::DnsServer {
        id: Uuid::new_v4(),
        name: input.name.trim().to_string(),
        kind: input.kind,
        endpoint: input.endpoint.trim().to_string(),
        port: input.port.filter(|&p| p > 0),
        tls_server_name: input
            .tls_server_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        route_via: input.route_via,
    };
    let id = server.id;
    let cfg = state
        .update_config(|c| {
            c.dns_servers.push(server);
            c.validate()?;
            Ok(())
        })
        .await?;
    info!(dns_id = %id, "added DNS server");
    Ok(cfg)
}

#[tauri::command]
pub async fn update_dns_server(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
    input: DnsServerInput,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            let Some(existing) = c.dns_servers.iter_mut().find(|d| d.id == id) else {
                anyhow::bail!("DNS server {id} not found");
            };
            existing.name = input.name.trim().to_string();
            existing.kind = input.kind;
            existing.endpoint = input.endpoint.trim().to_string();
            existing.port = input.port.filter(|&p| p > 0);
            existing.tls_server_name = input
                .tls_server_name
                .clone()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            existing.route_via = input.route_via.clone();
            c.validate()?;
            Ok(())
        })
        .await?;
    info!(dns_id = %id, "updated DNS server");
    Ok(cfg)
}

fn apply_delete_dns_server(c: &mut Config, id: Uuid) {
    c.dns_servers.retain(|d| d.id != id);
    if c.settings.default_dns_id == Some(id) {
        c.settings.default_dns_id = None;
    }
    for proxy in &mut c.proxies {
        if proxy.dns_server_id == Some(id) {
            proxy.dns_server_id = None;
        }
    }
    for app in &mut c.apps {
        if app.dns_server_id == Some(id) {
            app.dns_server_id = None;
        }
    }
    c.adapter_dns.retain(|_, v| *v != id);
}

#[tauri::command]
pub async fn delete_dns_server(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            apply_delete_dns_server(c, id);
            Ok(())
        })
        .await?;
    info!(dns_id = %id, "deleted DNS server");
    Ok(cfg)
}

#[tauri::command]
pub async fn set_dns_route_via(
    state: State<'_, Arc<AppState>>,
    dns_id: Uuid,
    route_via: Target,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            let Some(existing) = c.dns_servers.iter_mut().find(|d| d.id == dns_id) else {
                anyhow::bail!("DNS server {dns_id} not found");
            };
            existing.route_via = route_via.clone();
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_default_dns(
    state: State<'_, Arc<AppState>>,
    dns_id: Option<Uuid>,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            c.settings.default_dns_id = dns_id;
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_proxy_dns(
    state: State<'_, Arc<AppState>>,
    proxy_id: Uuid,
    dns_id: Option<Uuid>,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            let Some(p) = c.proxies.iter_mut().find(|p| p.id == proxy_id) else {
                anyhow::bail!("proxy {proxy_id} not found");
            };
            p.dns_server_id = dns_id;
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_app_dns(
    state: State<'_, Arc<AppState>>,
    app_id: Uuid,
    dns_id: Option<Uuid>,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            let Some(app) = c.apps.iter_mut().find(|a| a.id == app_id) else {
                anyhow::bail!("app {app_id} not found");
            };
            app.dns_server_id = dns_id;
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_adapter_dns(
    state: State<'_, Arc<AppState>>,
    adapter_id: String,
    dns_id: Option<Uuid>,
) -> Result<Config, CommandError> {
    let trimmed = adapter_id.trim().to_string();
    if trimmed.is_empty() {
        return Err(CommandError::new(
            "INVALID_ADAPTER",
            "Adapter ID cannot be empty.",
        ));
    }
    let cfg = state
        .update_config(|c| {
            match dns_id {
                Some(id) => {
                    c.adapter_dns.insert(trimmed.clone(), id);
                }
                None => {
                    c.adapter_dns.remove(&trimmed);
                }
            }
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn test_dns_server(
    state: State<'_, Arc<AppState>>,
    id: Uuid,
) -> Result<pb_core::DnsHealth, CommandError> {
    Ok(state.test_dns_server(id).await)
}

#[tauri::command]
pub async fn get_hotspot_status(
    state: State<'_, Arc<AppState>>,
) -> Result<pb_core::HotspotStatus, CommandError> {
    Ok(state.get_hotspot_status().await)
}

#[tauri::command]
pub async fn save_hotspot_config(
    state: State<'_, Arc<AppState>>,
    mut config: pb_core::HotspotConfig,
    passphrase: Option<String>,
) -> Result<Config, CommandError> {
    if let Some(ref pw) = passphrase {
        if !pw.is_empty() {
            pb_service::hotspot::validate_hotspot_passphrase(pw)
                .map_err(|msg| CommandError::new("INVALID_HOTSPOT_CONFIG", msg))?;
            let key = credential_key_for_hotspot();
            state
                .credentials
                .set_password(&key, pw)
                .map_err(|e| CommandError::new("CREDENTIAL_STORE_ERROR", e.to_string()))?;
            config.credential_key = Some(key);
        }
    }
    let cfg = state
        .update_config(|c| {
            let keep_key = config
                .credential_key
                .clone()
                .or_else(|| c.hotspot.credential_key.clone());
            c.hotspot = pb_core::HotspotConfig {
                credential_key: keep_key,
                ..config.clone()
            };
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_hotspot_source_adapter(
    state: State<'_, Arc<AppState>>,
    adapter_id: Option<String>,
) -> Result<Config, CommandError> {
    let normalized = adapter_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg = state
        .update_config(|c| {
            c.hotspot.source_adapter_id = normalized.clone();
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn set_hotspot_proxy_target(
    state: State<'_, Arc<AppState>>,
    target: Target,
) -> Result<Config, CommandError> {
    let cfg = state
        .update_config(|c| {
            c.hotspot.proxy_target = target.clone();
            c.validate()?;
            Ok(())
        })
        .await?;
    Ok(cfg)
}

#[tauri::command]
pub async fn start_hotspot(
    state: State<'_, Arc<AppState>>,
    mut config: pb_core::HotspotConfig,
    passphrase: Option<String>,
) -> Result<pb_core::HotspotStatus, CommandError> {
    let effective_pw = match passphrase {
        Some(pw) if !pw.is_empty() => {
            pb_service::hotspot::validate_hotspot_passphrase(&pw)
                .map_err(|msg| CommandError::new("INVALID_HOTSPOT_CONFIG", msg))?;
            let key = credential_key_for_hotspot();
            state
                .credentials
                .set_password(&key, &pw)
                .map_err(|e| CommandError::new("CREDENTIAL_STORE_ERROR", e.to_string()))?;
            config.credential_key = Some(key);
            Some(pw)
        }
        _ => {
            let key = config
                .credential_key
                .clone()
                .unwrap_or_else(credential_key_for_hotspot);
            pb_relay::CredentialStore::get_password(state.credentials.as_ref(), &key)
        }
    };

    let cfg_copy = config.clone();
    state
        .update_config(|c| {
            c.hotspot = pb_core::HotspotConfig {
                enabled: true,
                credential_key: cfg_copy
                    .credential_key
                    .clone()
                    .or_else(|| c.hotspot.credential_key.clone()),
                ..cfg_copy.clone()
            };
            c.validate()?;
            Ok(())
        })
        .await?;

    state
        .start_hotspot(config, effective_pw)
        .await
        .map_err(|msg| CommandError::new("HOTSPOT_ERROR", msg))
}

#[tauri::command]
pub async fn stop_hotspot(
    state: State<'_, Arc<AppState>>,
) -> Result<pb_core::HotspotStatus, CommandError> {
    let _ = state
        .update_config(|c| {
            c.hotspot.enabled = false;
            Ok(())
        })
        .await;
    state
        .stop_hotspot()
        .await
        .map_err(|msg| CommandError::new("HOTSPOT_ERROR", msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_info_serializes_m4_fields() {
        let proxy_id = Uuid::new_v4();
        let mut proxy_health = HashMap::new();
        proxy_health.insert(proxy_id, ProxyHealth::unknown());

        let info = BootstrapInfo {
            app_version: crate::state::APP_VERSION.to_string(),
            config: Config::default(),
            status: EngineStatus::Stopped,
            elevated: false,
            service_connected: true,
            service_mode: Some("service".into()),
            config_path: r"C:\Users\me\AppData\Roaming\Easy-Proxy\config\config.json".into(),
            recovery_notice: None,
            logs_dir: r"C:\Users\me\AppData\Roaming\Easy-Proxy\config\logs".into(),
            autostart_enabled: true,
            proxy_health,
            network_adapters: Vec::new(),
        };

        let val = serde_json::to_value(&info).unwrap();
        assert_eq!(val["elevated"], false);
        assert_eq!(val["service_connected"], true);
        assert_eq!(val["service_mode"], "service");
        assert_eq!(
            val["logs_dir"],
            r"C:\Users\me\AppData\Roaming\Easy-Proxy\config\logs"
        );
        assert_eq!(val["autostart_enabled"], true);
        assert!(val["proxy_health"][proxy_id.to_string()].is_object());
        assert_eq!(val["config"]["settings"]["minimize_to_tray"], true);
        assert_eq!(val["config"]["settings"]["health_check_interval_secs"], 60);
    }

    #[test]
    fn set_default_target_validates_and_delete_proxy_resets_default_target() {
        let p1 = Uuid::new_v4();
        let missing = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p1,
            name: "Local".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: Some("cred:p1".into()),
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: Uuid::new_v4(),
            exe_path: r"C:\Apps\Chrome.exe".into(),
            display_name: "Chrome".into(),
            include_children: true,
            target: Target::Proxy(p1),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        assert!(apply_set_default_target(&mut cfg, Target::Proxy(missing)).is_err());
        apply_set_default_target(&mut cfg, Target::Proxy(p1)).unwrap();
        assert_eq!(cfg.settings.default_target, Target::Proxy(p1));

        let removed_key = apply_delete_proxy(&mut cfg, p1, DeleteProxyMode::RemoveEdges);
        assert_eq!(removed_key.as_deref(), Some("cred:p1"));
        assert_eq!(cfg.settings.default_target, Target::Direct);
        assert_eq!(cfg.apps[0].target, Target::Direct);
    }

    #[test]
    fn set_remove_child_rule_and_delete_proxy_cleanup() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let missing_proxy = Uuid::new_v4();
        let app_id = Uuid::new_v4();

        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p1,
            name: "p1".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: p2,
            name: "p2".into(),
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: 8080,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_id,
            exe_path: r"C:\Apps\Codex.exe".into(),
            display_name: "Codex".into(),
            include_children: true,
            target: Target::Proxy(p1),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        // Path validation accepts full path, UNC path, and basename, rejecting invalid/relative/non-exe paths
        let py_clean = validate_exe_path(r"\\?\C:/Python312/Python.exe").unwrap();
        assert_eq!(py_clean, r"C:\Python312\Python.exe");
        assert_eq!(validate_exe_path("ssh.exe").unwrap(), "ssh.exe");
        assert_eq!(
            validate_exe_path(r"\\server\share\tool.exe").unwrap(),
            r"\\server\share\tool.exe"
        );
        assert!(validate_exe_path("").is_err());
        assert!(validate_exe_path(".exe").is_err());
        assert!(validate_exe_path("script.bat").is_err());
        assert!(validate_exe_path(r"\ssh.exe").is_err());
        assert!(validate_exe_path("/ssh.exe").is_err());
        assert!(validate_exe_path("C:ssh.exe").is_err());
        assert!(validate_exe_path(r"C:dir\ssh.exe").is_err());
        assert!(validate_exe_path(r"relative\ssh.exe").is_err());

        // Missing proxy / missing app / self-exe rejected with stable error codes
        let err_proxy = CommandError::from(
            apply_set_child_rule(
                &mut cfg,
                app_id,
                py_clean.clone(),
                None,
                Target::Proxy(missing_proxy),
            )
            .unwrap_err(),
        );
        assert_eq!(err_proxy.code, "PROXY_NOT_FOUND");

        let err_app = CommandError::from(
            apply_set_child_rule(
                &mut cfg,
                Uuid::new_v4(),
                py_clean.clone(),
                None,
                Target::Direct,
            )
            .unwrap_err(),
        );
        assert_eq!(err_app.code, "APP_NOT_FOUND");

        let err_self = CommandError::from(
            apply_set_child_rule(
                &mut cfg,
                app_id,
                r"c:\apps\codex.exe".into(),
                None,
                Target::Direct,
            )
            .unwrap_err(),
        );
        assert_eq!(err_self.code, "INVALID_EXE_PATH");

        // Add child rule by full path
        apply_set_child_rule(
            &mut cfg,
            app_id,
            py_clean,
            Some("Python Override".into()),
            Target::Proxy(p2),
        )
        .unwrap();
        assert_eq!(cfg.apps[0].child_rules.len(), 1);
        let rule_id = cfg.apps[0].child_rules[0].id;
        assert_eq!(cfg.apps[0].child_rules[0].display_name, "Python Override");
        assert_eq!(cfg.apps[0].child_rules[0].target, Target::Proxy(p2));

        // Update existing child rule with differently cased/formatted same normalized path keeps same id
        let py_alt = validate_exe_path(r"c:\python312\python.exe").unwrap();
        apply_set_child_rule(&mut cfg, app_id, py_alt, None, Target::Direct).unwrap();
        assert_eq!(cfg.apps[0].child_rules.len(), 1);
        assert_eq!(cfg.apps[0].child_rules[0].id, rule_id);
        assert_eq!(cfg.apps[0].child_rules[0].target, Target::Direct);
        assert_eq!(cfg.apps[0].child_rules[0].display_name, "Python Override");

        // Add basename child rule targeting p1
        let ssh_clean = validate_exe_path("ssh.exe").unwrap();
        apply_set_child_rule(&mut cfg, app_id, ssh_clean, None, Target::Proxy(p1)).unwrap();
        assert_eq!(cfg.apps[0].child_rules.len(), 2);

        // delete_proxy updates matching app.child_rules to replacement
        apply_delete_proxy(&mut cfg, p1, DeleteProxyMode::BlockApps);
        assert_eq!(cfg.apps[0].target, Target::Block);
        assert_eq!(cfg.apps[0].child_rules[0].target, Target::Direct);
        assert_eq!(cfg.apps[0].child_rules[1].target, Target::Block);

        // remove_child_rule rejects missing parent_app_id and missing rule_id with stable codes
        let err_rm_app = CommandError::from(
            apply_remove_child_rule(&mut cfg, Uuid::new_v4(), rule_id).unwrap_err(),
        );
        assert_eq!(err_rm_app.code, "APP_NOT_FOUND");

        let err_rm_rule = CommandError::from(
            apply_remove_child_rule(&mut cfg, app_id, Uuid::new_v4()).unwrap_err(),
        );
        assert_eq!(err_rm_rule.code, "CHILD_RULE_NOT_FOUND");
        assert_eq!(cfg.apps[0].child_rules.len(), 2);

        // remove_child_rule deletes only the matching rule
        apply_remove_child_rule(&mut cfg, app_id, rule_id).unwrap();
        assert_eq!(cfg.apps[0].child_rules.len(), 1);
        assert_eq!(cfg.apps[0].child_rules[0].exe_path, "ssh.exe");
    }

    #[test]
    fn adapter_target_validation_and_proxy_adapter_binding_work() {
        let p1 = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p1,
            name: "p1".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });

        assert!(validate_target_proxy(&cfg, &Target::Adapter("   ".into())).is_err());
        apply_set_default_target(&mut cfg, Target::Adapter("{WIFI-GUID}".into())).unwrap();
        assert_eq!(
            cfg.settings.default_target,
            Target::Adapter("{WIFI-GUID}".into())
        );

        apply_set_proxy_adapter(&mut cfg, p1, Some(" {LAN-GUID} ".into())).unwrap();
        assert_eq!(cfg.proxies[0].adapter_id.as_deref(), Some("{LAN-GUID}"));

        apply_set_proxy_adapter(&mut cfg, p1, Some("   ".into())).unwrap();
        assert_eq!(cfg.proxies[0].adapter_id, None);
        assert!(apply_set_proxy_adapter(&mut cfg, Uuid::new_v4(), None).is_err());
    }

    #[test]
    fn proxy_chaining_clears_adapter_rejects_cycle_and_detaches_on_delete() {
        let p_a = Uuid::new_v4();
        let p_b = Uuid::new_v4();
        let mut cfg = Config::default();
        for (id, name, adapter) in [
            (p_a, "A", Some("{NIC-A}".into())),
            (p_b, "B", Some("{NIC-B}".into())),
        ] {
            cfg.proxies.push(Proxy {
                id,
                name: name.into(),
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: 1080,
                username: None,
                credential_key: None,
                adapter_id: adapter,
                upstream_proxy_id: None,
                dns_server_id: None,
            });
        }

        // Wiring A -> B clears A's local adapter_id; B keeps its own adapter_id.
        apply_set_proxy_upstream(&mut cfg, p_a, Some(p_b)).unwrap();
        assert_eq!(cfg.proxies[0].upstream_proxy_id, Some(p_b));
        assert_eq!(cfg.proxies[0].adapter_id, None);
        assert_eq!(cfg.proxies[1].adapter_id.as_deref(), Some("{NIC-B}"));

        // Cycle B -> A is rejected.
        assert!(apply_set_proxy_upstream(&mut cfg, p_b, Some(p_a)).is_err());

        // Deleting B detaches A cleanly.
        let _ = apply_delete_proxy(&mut cfg, p_b, DeleteProxyMode::RemoveEdges);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].upstream_proxy_id, None);
    }
}
