//! `easy-proxy-service` binary supporting Windows SCM `--service`, elevated `--helper`,
//! and foreground `--standalone` console modes.

use std::path::PathBuf;

#[cfg(not(windows))]
use anyhow::bail;
use anyhow::{Context, Result};
use clap::{ArgGroup, Parser};
use pb_core::Config;
use pb_service::logging::init_service_logging;
use pb_service::pipe::DEFAULT_PIPE_NAME;
use pb_service::protocol::ServiceMode;
use pb_service::win_service::{
    resolve_effective_allowed_sid, ServiceLaunchParams, DEFAULT_SERVICE_NAME,
};

#[derive(Parser, Debug)]
#[command(
    name = "easy-proxy-service",
    about = "Easy-Proxy privileged packet interception service and Named Pipe RPC daemon"
)]
#[command(group(
    ArgGroup::new("mode")
        .args(["service", "helper", "standalone"])
        .multiple(false)
))]
struct Cli {
    /// Run as a Windows Service (`SERVICE_WIN32_OWN_PROCESS`) via SCM.
    #[arg(long)]
    service: bool,

    /// Run as an elevated out-of-process helper (portable / uninstalled mode).
    #[arg(long)]
    helper: bool,

    /// Run as a foreground console server (default).
    #[arg(long)]
    standalone: bool,

    /// Windows Named Pipe name.
    #[arg(long, default_value = DEFAULT_PIPE_NAME)]
    pipe: String,

    /// Windows user SID (`S-1-...`) permitted to connect to the Named Pipe.
    #[arg(long)]
    allowed_sid: Option<String>,

    /// Exit cleanly after connected client(s) disconnect (for `--helper` mode).
    #[arg(long)]
    exit_on_disconnect: bool,

    /// Windows SCM service name (used with `--service`).
    #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
    service_name: String,

    /// Optional initial JSON config path to load at startup (for standalone testing).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Default log filter level (overridden by `RUST_LOG`).
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Offline verification mode: path to `latest.json` manifest to verify with the compiled-in public key.
    #[arg(long, requires = "verify_installer")]
    verify_manifest: Option<PathBuf>,

    /// Offline verification mode: path to the signed NSIS installer `.exe` matching `--verify-manifest`.
    #[arg(long, requires = "verify_manifest")]
    verify_installer: Option<PathBuf>,
}

impl Cli {
    fn mode(&self) -> ServiceMode {
        if self.service {
            ServiceMode::Service
        } else if self.helper {
            ServiceMode::Helper
        } else {
            ServiceMode::Standalone
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if let (Some(manifest_path), Some(installer_path)) = (
        cli.verify_manifest.as_deref(),
        cli.verify_installer.as_deref(),
    ) {
        let manifest_bytes = std::fs::read(manifest_path)
            .with_context(|| format!("failed to read manifest {}", manifest_path.display()))?;
        let manifest: pb_service::updater::ReleaseManifest =
            serde_json::from_slice(&manifest_bytes)
                .with_context(|| format!("failed to parse manifest {}", manifest_path.display()))?;
        let version = pb_service::updater::parse_semver(&manifest.version)?;
        let asset = manifest
            .platforms
            .get(pb_service::updater::WINDOWS_X64_PLATFORM)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "manifest missing `{}` platform entry",
                    pb_service::updater::WINDOWS_X64_PLATFORM
                )
            })?;
        pb_service::updater::validate_initial_download_url(&asset.url)?;
        let installer_bytes = std::fs::read(installer_path)
            .with_context(|| format!("failed to read installer {}", installer_path.display()))?;
        pb_service::updater::verify_installer_signature_for_version(
            pb_service::updater::compiled_public_key(),
            &asset.signature,
            &installer_bytes,
            Some(&version),
        )?;
        println!(
            "OK: verified Easy-Proxy v{} ({} bytes) against compiled-in Minisign public key",
            version,
            installer_bytes.len()
        );
        return Ok(());
    }

    let mode = cli.mode();
    let _log_guard = init_service_logging(mode, &cli.log_level);

    let initial_config = match cli.config.as_deref() {
        Some(path) => Config::load(path)
            .with_context(|| format!("failed to load config from {}", path.display()))?,
        None => Config::default(),
    };

    let allowed_sid = resolve_effective_allowed_sid(cli.allowed_sid.as_deref(), mode)
        .context("invalid --allowed-sid value")?;

    #[cfg(windows)]
    {
        match mode {
            ServiceMode::Service => {
                pb_service::win_service::run_windows_service(ServiceLaunchParams {
                    service_name: cli.service_name,
                    pipe_name: cli.pipe,
                    allowed_sid,
                    initial_config,
                })?;
            }
            ServiceMode::Helper | ServiceMode::Standalone => {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .context("failed to build Tokio runtime")?;
                rt.block_on(pb_service::win_service::run_foreground_server(
                    mode,
                    cli.pipe,
                    allowed_sid,
                    cli.exit_on_disconnect,
                    initial_config,
                ))?;
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (initial_config, allowed_sid);
        bail!(
            "easy-proxy-service Windows Named Pipe & SCM modes are only supported on Windows (mode={mode:?})"
        );
    }
}
