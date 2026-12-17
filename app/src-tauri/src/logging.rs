//! Rotating file logging (Section 14): `%APPDATA%\Easy-Proxy\logs\easy-proxy.log.YYYY-MM-DD`
//! via `tracing-appender` (daily rotation, non-blocking writer) plus a stderr layer.
//!
//! Passwords are never passed to `tracing` anywhere in Easy-Proxy; this module only
//! configures sinks.

use std::path::PathBuf;

use directories::ProjectDirs;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

/// Base name of the daily-rotated log file.
pub const LOG_FILE_PREFIX: &str = "easy-proxy.log";

/// Number of rotated daily log files kept on disk.
const MAX_LOG_FILES: usize = 14;

/// Resolves the logs directory: `ProjectDirs::config_dir()/logs`
/// (`%APPDATA%\Easy-Proxy\config\logs` on Windows). Falls back to `<exe dir>\logs`.
pub fn resolve_logs_dir() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("", "", "Easy-Proxy") {
        return dirs.config_dir().join("logs");
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("logs")))
        .unwrap_or_else(|| PathBuf::from("logs"))
}

/// Installs the global tracing subscriber (stderr + daily rotating file).
///
/// The returned [`WorkerGuard`] MUST be kept alive for the whole application lifetime,
/// otherwise buffered log lines are lost. Returns `None` if the file sink could not be
/// created (stderr logging still works in that case).
pub fn init_logging() -> Option<WorkerGuard> {
    let make_filter =
        || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let stderr_layer = fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_filter(make_filter());

    let logs_dir = resolve_logs_dir();
    let file_setup = std::fs::create_dir_all(&logs_dir)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            tracing_appender::rolling::Builder::new()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix(LOG_FILE_PREFIX)
                .max_log_files(MAX_LOG_FILES)
                .build(&logs_dir)
                .map_err(|e| e.to_string())
        });

    let guard = match file_setup {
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
            tracing::info!(logs_dir = %logs_dir.display(), "file logging initialized");
            Some(guard)
        }
        Err(err) => {
            let _ = tracing_subscriber::registry().with(stderr_layer).try_init();
            tracing::warn!(logs_dir = %logs_dir.display(), "file logging unavailable: {err}");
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
            tracing::error!(location = %location, payload = %payload, "application panicked");
            prev(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_dir_is_under_config_dir() {
        let dir = resolve_logs_dir();
        assert!(dir.ends_with("logs"));
        if let Some(cfg_path) = pb_core::Config::default_path() {
            // logs dir is a sibling of config.json
            assert_eq!(dir.parent(), cfg_path.parent());
        }
    }
}
