//! Rotating file logging for `easy-proxy-service` (Section 14).
//!
//! - `--service` writes to `%ProgramData%\Easy-Proxy\logs`
//! - `--helper` and `--standalone` write to `%LOCALAPPDATA%\Easy-Proxy\logs`
//! - Falls back to `%TEMP%\Easy-Proxy\logs` (or stderr-only) if unwritable so service startup
//!   never fails on restricted log directories.

use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

use crate::protocol::ServiceMode;

pub const SERVICE_LOG_FILE_PREFIX: &str = "easy-proxy-service.log";
const MAX_LOG_FILES: usize = 14;

/// Resolves the primary log directory for the given [`ServiceMode`].
pub fn resolve_service_logs_dir(mode: ServiceMode) -> PathBuf {
    match mode {
        ServiceMode::Service => {
            if let Some(pd) = std::env::var_os("ProgramData") {
                if !pd.is_empty() {
                    return PathBuf::from(pd).join("Easy-Proxy").join("logs");
                }
            }
            #[cfg(windows)]
            {
                PathBuf::from(r"C:\ProgramData\Easy-Proxy\logs")
            }
            #[cfg(not(windows))]
            {
                std::env::temp_dir().join("Easy-Proxy").join("logs")
            }
        }
        ServiceMode::Helper | ServiceMode::Standalone => {
            if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                if !local.is_empty() {
                    return PathBuf::from(local).join("Easy-Proxy").join("logs");
                }
            }
            if let Some(dirs) = ProjectDirs::from("", "", "Easy-Proxy") {
                return dirs.data_local_dir().join("logs");
            }
            std::env::temp_dir().join("Easy-Proxy").join("logs")
        }
    }
}

fn fallback_temp_logs_dir() -> PathBuf {
    std::env::temp_dir().join("Easy-Proxy").join("logs")
}

fn try_build_appender(
    dir: &Path,
) -> Result<tracing_appender::rolling::RollingFileAppender, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(SERVICE_LOG_FILE_PREFIX)
        .max_log_files(MAX_LOG_FILES)
        .build(dir)
        .map_err(|e| e.to_string())
}

/// Initializes structured `tracing` logging (stderr + daily rotating file).
///
/// The returned [`WorkerGuard`] must stay alive for the process lifetime so buffered logs
/// flush on exit. Never fails service startup even if file sinks are unwritable.
pub fn init_service_logging(mode: ServiceMode, default_level: &str) -> Option<WorkerGuard> {
    let make_filter =
        || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let stderr_layer = fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_filter(make_filter());

    let primary_dir = resolve_service_logs_dir(mode);
    let mut chosen_dir = primary_dir.clone();
    let appender_res = try_build_appender(&primary_dir).or_else(|primary_err| {
        let temp_dir = fallback_temp_logs_dir();
        if temp_dir != primary_dir {
            chosen_dir = temp_dir.clone();
            try_build_appender(&temp_dir)
                .map_err(|temp_err| format!("primary: {primary_err}; temp: {temp_err}"))
        } else {
            Err(primary_err)
        }
    });

    let guard = match appender_res {
        Ok(appender) => {
            let (writer, guard) = tracing_appender::non_blocking(appender);
            let file_layer = fmt::layer()
                .with_ansi(false)
                .with_target(true)
                .with_writer(writer)
                .with_filter(make_filter());
            let _ = tracing_subscriber::registry()
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
            tracing::info!(
                mode = ?mode,
                logs_dir = %chosen_dir.display(),
                "service logging initialized"
            );
            Some(guard)
        }
        Err(err) => {
            let _ = tracing_subscriber::registry().with(stderr_layer).try_init();
            tracing::warn!(
                mode = ?mode,
                logs_dir = %primary_dir.display(),
                "service file logging unavailable (continuing with stderr): {err}"
            );
            None
        }
    };

    install_panic_hook();
    guard
}

fn install_panic_hook() {
    static HOOK_ONCE: std::sync::Once = std::sync::Once::new();
    HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let location = info
                .location()
                .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
                .unwrap_or_else(|| "<unknown>".to_string());
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "<non-string panic payload>".to_string()
            };
            tracing::error!(
                location = %location,
                payload = %payload,
                "easy-proxy-service panicked"
            );
            prev(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_distinct_logs_dirs_for_service_and_helper() {
        let svc_dir = resolve_service_logs_dir(ServiceMode::Service);
        let helper_dir = resolve_service_logs_dir(ServiceMode::Helper);
        let standalone_dir = resolve_service_logs_dir(ServiceMode::Standalone);
        assert!(svc_dir.ends_with("logs"));
        assert!(helper_dir.ends_with("logs"));
        assert_eq!(helper_dir, standalone_dir);
    }
}
