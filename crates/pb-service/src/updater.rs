//! Cryptographically verified GitHub Releases auto-updater shared by `easy-proxy-service`
//! (for silent, zero-UAC per-machine upgrades under `LocalSystem`) and `approute-app`
//! (for status checks and UAC fallback when no privileged service is connected).
//!
//! Security invariants:
//! - Manifest endpoint (`DEFAULT_UPDATE_MANIFEST_URL`) and Minisign public key
//!   (`updater-pubkey.txt`) are compiled into the binary; RPC clients cannot supply URLs,
//!   file paths, or keys.
//! - Installer download URLs and every HTTP redirect target are restricted to HTTPS on
//!   GitHub's release asset hosts.
//! - SemVer downgrade protection rejects versions `<= current_version`.
//! - Every downloaded installer is verified against the compiled-in Minisign Ed25519
//!   public key before touching the staging directory.
//! - Privileged staging writes exclusively into `%ProgramData%\Easy-Proxy\updates` with a
//!   protected Windows DACL granting access only to `SYSTEM` and `BUILTIN\Administrators`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use minisign_verify::{PublicKey, Signature};
use pb_core::{UpdatePhase, UpdateProgress};
use reqwest::redirect;
use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;
use url::Url;
use uuid::Uuid;

/// Pinned GitHub Releases manifest URL (`latest.json`, Tauri v2 updater format).
pub const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://github.com/a-javadi/Easy-Proxy/releases/latest/download/latest.json";

/// Expected path prefix for official release asset downloads on `github.com`.
pub const EXPECTED_GITHUB_DOWNLOAD_PREFIX: &str = "/a-javadi/Easy-Proxy/releases/download/";

/// Platform key inside `latest.json` for Windows x64 NSIS installers.
pub const WINDOWS_X64_PLATFORM: &str = "windows-x86_64";

/// Maximum accepted size of `latest.json` (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Maximum accepted size of a downloaded installer executable (128 MiB).
pub const MAX_INSTALLER_BYTES: u64 = 128 * 1024 * 1024;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MANIFEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const INSTALLER_CONNECT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum time without receiving any installer bytes before the download is aborted.
/// (A fixed total timeout would abort healthy-but-slow downloads on poor connections.)
const INSTALLER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Absolute safety cap for a single installer download (1 hour).
const INSTALLER_TOTAL_TIMEOUT: Duration = Duration::from_secs(3600);
const USER_AGENT: &str = concat!("Easy-Proxy-Updater/", env!("CARGO_PKG_VERSION"));

/// Trusted hosts allowed for GitHub Release downloads and CDN redirects.
const TRUSTED_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Compiled-in Minisign public key (overridable at compile time via `EASY_PROXY_UPDATER_PUBKEY`).
pub fn compiled_public_key() -> &'static str {
    option_env!("EASY_PROXY_UPDATER_PUBKEY")
        .unwrap_or(include_str!("../updater-pubkey.txt"))
        .trim()
}

/// Structured update check metadata returned over Named Pipe RPC and Tauri IPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateInfo {
    pub available: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
    pub download_url: Option<String>,
    pub silent_supported: bool,
}

/// Result returned when an update installer has been verified, staged, and spawned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateInstallResult {
    pub version: String,
    pub silent: bool,
    pub installer_pid: Option<u32>,
}

/// Tauri v2-compatible `latest.json` release manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub pub_date: Option<String>,
    pub platforms: HashMap<String, PlatformAsset>,
}

/// Per-platform release artifact entry inside [`ReleaseManifest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformAsset {
    pub url: String,
    pub signature: String,
}

/// Structured error codes emitted by the updater subsystem.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("failed to check for updates: {0}")]
    CheckFailed(String),
    #[error("failed to download update: {0}")]
    DownloadFailed(String),
    #[error("update download URL is untrusted: {0}")]
    UntrustedUrl(String),
    #[error("update cryptographic signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("already running the latest version ({current})")]
    AlreadyLatest { current: String },
    #[error("expected version {expected} does not match latest release {actual}")]
    VersionMismatch { expected: String, actual: String },
    #[error("failed to stage verified update installer: {0}")]
    StageFailed(String),
    #[error("failed to launch verified update installer: {0}")]
    InstallFailed(String),
}

impl UpdateError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::CheckFailed(_) => "UPDATE_CHECK_FAILED",
            Self::DownloadFailed(_) => "UPDATE_DOWNLOAD_FAILED",
            Self::UntrustedUrl(_) => "UPDATE_UNTRUSTED_URL",
            Self::SignatureInvalid(_) => "UPDATE_SIGNATURE_INVALID",
            Self::AlreadyLatest { .. } => "UPDATE_ALREADY_LATEST",
            Self::VersionMismatch { .. } => "UPDATE_CHECK_FAILED",
            Self::StageFailed(_) => "UPDATE_STAGE_FAILED",
            Self::InstallFailed(_) => "UPDATE_INSTALL_FAILED",
        }
    }
}

/// Parses a SemVer version string, tolerating an optional leading `v` or `V`.
pub fn parse_semver(raw: &str) -> Result<Version, UpdateError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    Version::parse(stripped)
        .map_err(|e| UpdateError::CheckFailed(format!("invalid semver `{raw}`: {e}")))
}

/// Decodes a Minisign public key from either Tauri's base64-wrapped `.pub` format or raw Minisign text.
pub fn parse_public_key(raw: &str) -> Result<PublicKey, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UpdateError::SignatureInvalid(
            "updater public key is empty".to_string(),
        ));
    }

    if let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
            if let Ok(pk) = PublicKey::decode(decoded_str.trim()) {
                return Ok(pk);
            }
        }
    }

    if let Ok(pk) = PublicKey::decode(trimmed) {
        return Ok(pk);
    }

    PublicKey::from_base64(trimmed).map_err(|e| {
        UpdateError::SignatureInvalid(format!("failed to decode updater public key: {e}"))
    })
}

/// Decodes a Minisign signature from either base64-wrapped `.sig` text (Tauri `latest.json`) or raw `.sig` text.
pub fn parse_signature(raw: &str) -> Result<Signature, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UpdateError::SignatureInvalid(
            "release signature is empty".to_string(),
        ));
    }

    if let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
            if let Ok(sig) = Signature::decode(decoded_str.trim()) {
                return Ok(sig);
            }
        }
    }

    Signature::decode(trimmed).map_err(|e| {
        UpdateError::SignatureInvalid(format!("failed to decode release signature: {e}"))
    })
}

/// Verifies `data` against a Minisign Ed25519 `signature_str` using `pubkey_str`,
/// and enforces any signed `version:<ver>` field embedded in the Minisign trusted comment
/// (produced by `tauri signer sign --app-version`) against `expected_version` when present.
pub fn verify_installer_signature(
    pubkey_str: &str,
    signature_str: &str,
    data: &[u8],
) -> Result<(), UpdateError> {
    verify_installer_signature_for_version(pubkey_str, signature_str, data, None)
}

/// Like [`verify_installer_signature`], additionally validating any signed `version:<ver>`
/// field in the trusted comment against `expected_version`.
pub fn verify_installer_signature_for_version(
    pubkey_str: &str,
    signature_str: &str,
    data: &[u8],
    expected_version: Option<&Version>,
) -> Result<(), UpdateError> {
    let pk = parse_public_key(pubkey_str)?;
    let sig = parse_signature(signature_str)?;
    pk.verify(data, &sig, true)
        .map_err(|e| UpdateError::SignatureInvalid(format!("signature mismatch: {e}")))?;

    if let Some(expected) = expected_version {
        for field in sig.trusted_comment().split('\t') {
            if let Some(signed_raw) = field.strip_prefix("version:") {
                let signed_ver = parse_semver(signed_raw).map_err(|e| {
                    UpdateError::SignatureInvalid(format!(
                        "invalid signed version in trusted comment: {e}"
                    ))
                })?;
                if &signed_ver != expected {
                    return Err(UpdateError::SignatureInvalid(format!(
                        "signed artifact version `{signed_ver}` does not match manifest version `{expected}`"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Validates that an initial download URL from `latest.json` strictly points to an HTTPS
/// `.exe` asset under `https://github.com/a-javadi/Easy-Proxy/releases/download/...`.
pub fn validate_initial_download_url(raw_url: &str) -> Result<Url, UpdateError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| UpdateError::UntrustedUrl(format!("invalid URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(UpdateError::UntrustedUrl(format!(
            "non-HTTPS scheme `{}` is forbidden",
            parsed.scheme()
        )));
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(UpdateError::UntrustedUrl(
            "embedded credentials in URL are forbidden".to_string(),
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(UpdateError::UntrustedUrl("missing host".to_string()));
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return Err(UpdateError::UntrustedUrl(format!(
            "host `{host}` is not github.com"
        )));
    }
    let path = parsed.path();
    if !path.starts_with(EXPECTED_GITHUB_DOWNLOAD_PREFIX)
        || path.contains("..")
        || !path.to_ascii_lowercase().ends_with(".exe")
    {
        return Err(UpdateError::UntrustedUrl(format!(
            "path `{path}` is outside official Easy-Proxy release assets"
        )));
    }
    Ok(parsed)
}

fn is_trusted_redirect_url(url: &Url) -> bool {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    TRUSTED_REDIRECT_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

fn build_http_client(allow_loopback_http: bool) -> Result<reqwest::Client, UpdateError> {
    let policy = redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects while fetching update");
        }
        let target = attempt.url().clone();
        if is_trusted_redirect_url(&target) || (allow_loopback_http && is_loopback_url(&target)) {
            attempt.follow()
        } else {
            attempt.error(format!("blocked redirect to untrusted URL `{target}`"))
        }
    });

    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .redirect(policy)
        .build()
        .map_err(|e| UpdateError::CheckFailed(format!("failed to initialize HTTP client: {e}")))
}

fn is_loopback_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
}

async fn fetch_manifest(
    client: &reqwest::Client,
    manifest_url: &str,
) -> Result<ReleaseManifest, UpdateError> {
    let mut resp = client
        .get(manifest_url)
        .timeout(MANIFEST_REQUEST_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| UpdateError::CheckFailed(e.to_string()))?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::CheckFailed(
            "release manifest (latest.json) is not published yet on GitHub Releases".to_string(),
        ));
    }
    if !status.is_success() {
        return Err(UpdateError::CheckFailed(format!(
            "GitHub returned HTTP {status}"
        )));
    }

    if let Some(len) = resp.content_length() {
        if len > MAX_MANIFEST_BYTES as u64 {
            return Err(UpdateError::CheckFailed(format!(
                "manifest size {len} bytes exceeds limit ({MAX_MANIFEST_BYTES})"
            )));
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| UpdateError::CheckFailed(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
            return Err(UpdateError::CheckFailed(format!(
                "manifest body exceeded {MAX_MANIFEST_BYTES} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice::<ReleaseManifest>(&buf)
        .map_err(|e| UpdateError::CheckFailed(format!("invalid latest.json: {e}")))
}

/// Checks GitHub Releases (`DEFAULT_UPDATE_MANIFEST_URL`) for a newer signed version.
pub async fn check_for_update(
    current_version: &str,
    silent_supported: bool,
) -> Result<UpdateInfo, UpdateError> {
    check_for_update_inner(
        DEFAULT_UPDATE_MANIFEST_URL,
        current_version,
        silent_supported,
        false,
    )
    .await
}

async fn check_for_update_inner(
    manifest_url: &str,
    current_version: &str,
    silent_supported: bool,
    allow_loopback_http: bool,
) -> Result<UpdateInfo, UpdateError> {
    let current = parse_semver(current_version)?;
    let client = build_http_client(allow_loopback_http)?;
    let manifest = fetch_manifest(&client, manifest_url).await?;
    let latest = parse_semver(&manifest.version)?;

    let platform = manifest
        .platforms
        .get(WINDOWS_X64_PLATFORM)
        .ok_or_else(|| {
            UpdateError::CheckFailed(format!(
                "manifest does not contain `{WINDOWS_X64_PLATFORM}` platform"
            ))
        })?;

    if !allow_loopback_http {
        validate_initial_download_url(&platform.url)?;
    }

    let available = latest > current;
    Ok(UpdateInfo {
        available,
        current_version: current.to_string(),
        latest_version: Some(latest.to_string()),
        notes: manifest.notes.filter(|n| !n.trim().is_empty()),
        pub_date: manifest.pub_date,
        download_url: Some(platform.url.clone()),
        silent_supported,
    })
}

/// Verified installer payload kept in memory until staged into a locked directory.
pub struct VerifiedUpdate {
    pub version: String,
    pub bytes: Vec<u8>,
}

/// Downloads the latest official release from the pinned GitHub endpoint, enforces
/// anti-downgrade SemVer rules, streams progress, and cryptographically verifies the
/// Minisign signature using the compiled-in public key.
pub async fn download_and_verify_update<F>(
    current_version: &str,
    expected_version: Option<&str>,
    on_progress: F,
) -> Result<VerifiedUpdate, UpdateError>
where
    F: FnMut(UpdateProgress),
{
    download_and_verify_update_inner(
        DEFAULT_UPDATE_MANIFEST_URL,
        compiled_public_key(),
        current_version,
        expected_version,
        false,
        on_progress,
    )
    .await
}

async fn download_and_verify_update_inner<F>(
    manifest_url: &str,
    pubkey_str: &str,
    current_version: &str,
    expected_version: Option<&str>,
    allow_loopback_http: bool,
    mut on_progress: F,
) -> Result<VerifiedUpdate, UpdateError>
where
    F: FnMut(UpdateProgress),
{
    on_progress(UpdateProgress {
        phase: UpdatePhase::Checking,
        version: expected_version.map(ToString::to_string),
        downloaded_bytes: 0,
        total_bytes: None,
    });

    let current = parse_semver(current_version)?;
    let client = build_http_client(allow_loopback_http)?;
    let manifest = fetch_manifest(&client, manifest_url).await?;
    let latest = parse_semver(&manifest.version)?;

    if latest <= current {
        return Err(UpdateError::AlreadyLatest {
            current: current.to_string(),
        });
    }

    if let Some(expected_raw) = expected_version {
        let expected = parse_semver(expected_raw)?;
        if latest != expected {
            return Err(UpdateError::VersionMismatch {
                expected: expected.to_string(),
                actual: latest.to_string(),
            });
        }
    }

    let platform = manifest
        .platforms
        .get(WINDOWS_X64_PLATFORM)
        .ok_or_else(|| {
            UpdateError::CheckFailed(format!(
                "manifest does not contain `{WINDOWS_X64_PLATFORM}` platform"
            ))
        })?;

    if allow_loopback_http {
        let parsed = Url::parse(&platform.url)
            .map_err(|e| UpdateError::UntrustedUrl(format!("invalid URL: {e}")))?;
        if !is_loopback_url(&parsed) {
            return Err(UpdateError::UntrustedUrl(platform.url.clone()));
        }
    } else {
        validate_initial_download_url(&platform.url)?;
    }

    let version_str = latest.to_string();
    let download_started = std::time::Instant::now();
    let mut resp = tokio::time::timeout(
        INSTALLER_CONNECT_RESPONSE_TIMEOUT,
        client.get(&platform.url).send(),
    )
    .await
    .map_err(|_| {
        UpdateError::DownloadFailed("timed out waiting for installer response headers".to_string())
    })?
    .map_err(|e| UpdateError::DownloadFailed(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(UpdateError::DownloadFailed(format!(
            "installer download returned HTTP {}",
            resp.status()
        )));
    }

    let total_bytes = resp.content_length();
    if let Some(len) = total_bytes {
        if len > MAX_INSTALLER_BYTES {
            return Err(UpdateError::DownloadFailed(format!(
                "installer size {len} bytes exceeds limit ({MAX_INSTALLER_BYTES})"
            )));
        }
    }

    let capacity = total_bytes
        .map(|n| usize::try_from(n).unwrap_or(0).min(16 * 1024 * 1024))
        .unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    let mut last_reported = 0u64;

    on_progress(UpdateProgress {
        phase: UpdatePhase::Downloading,
        version: Some(version_str.clone()),
        downloaded_bytes: 0,
        total_bytes,
    });

    loop {
        if download_started.elapsed() > INSTALLER_TOTAL_TIMEOUT {
            return Err(UpdateError::DownloadFailed(format!(
                "installer download exceeded {} seconds",
                INSTALLER_TOTAL_TIMEOUT.as_secs()
            )));
        }
        let next = tokio::time::timeout(INSTALLER_IDLE_TIMEOUT, resp.chunk())
            .await
            .map_err(|_| {
                UpdateError::DownloadFailed(format!(
                    "download stalled: no data received for {} seconds",
                    INSTALLER_IDLE_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| UpdateError::DownloadFailed(e.to_string()))?;
        let Some(chunk) = next else { break };
        let next_len = (bytes.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > MAX_INSTALLER_BYTES {
            return Err(UpdateError::DownloadFailed(format!(
                "installer exceeded maximum size ({MAX_INSTALLER_BYTES} bytes)"
            )));
        }
        bytes.extend_from_slice(&chunk);

        // Emit progress at least every 128 KiB (and on completion) to avoid flooding IPC.
        if next_len.saturating_sub(last_reported) >= 128 * 1024
            || total_bytes.is_some_and(|t| next_len >= t)
        {
            last_reported = next_len;
            on_progress(UpdateProgress {
                phase: UpdatePhase::Downloading,
                version: Some(version_str.clone()),
                downloaded_bytes: next_len,
                total_bytes,
            });
        }
    }

    if bytes.is_empty() {
        return Err(UpdateError::DownloadFailed(
            "downloaded installer was empty".to_string(),
        ));
    }

    on_progress(UpdateProgress {
        phase: UpdatePhase::Verifying,
        version: Some(version_str.clone()),
        downloaded_bytes: bytes.len() as u64,
        total_bytes: Some(bytes.len() as u64),
    });

    verify_installer_signature_for_version(pubkey_str, &platform.signature, &bytes, Some(&latest))?;

    info!(
        version = %version_str,
        bytes = bytes.len(),
        "verified signed Easy-Proxy update installer"
    );

    Ok(VerifiedUpdate {
        version: version_str,
        bytes,
    })
}

fn sanitize_version_for_filename(version: &str) -> String {
    version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn write_unique_installer_file(
    dir: &Path,
    version: &str,
    bytes: &[u8],
) -> Result<PathBuf, UpdateError> {
    use std::io::Write;

    // Best-effort cleanup of stale installers from previous upgrades.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                let _ = std::fs::remove_file(&p);
            }
        }
    }

    let safe_ver = sanitize_version_for_filename(version);
    let file_name = format!("Easy-Proxy-{safe_ver}-{}-setup.exe", Uuid::new_v4());
    let dest = dir.join(file_name);

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .map_err(|e| {
            UpdateError::StageFailed(format!("failed to create {}: {e}", dest.display()))
        })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&dest);
            UpdateError::StageFailed(format!("failed to write {}: {e}", dest.display()))
        })?;

    Ok(dest)
}

#[cfg(windows)]
mod win_stage {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use tracing::{info, warn};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
    };
    use windows::Win32::System::Threading::{
        CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, DETACHED_PROCESS,
    };

    use super::{write_unique_installer_file, UpdateError};

    /// Protected DACL granting Full Control ONLY to LocalSystem (`SY`) and Administrators (`BA`).
    const ADMIN_SYSTEM_ONLY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn reject_if_reparse_point(path: &Path) -> Result<(), UpdateError> {
        let wide = to_wide_null(path.as_os_str());
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(UpdateError::StageFailed(format!(
                "cannot inspect attributes of {}",
                path.display()
            )));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(UpdateError::StageFailed(format!(
                "refusing to stage update into symlink/reparse point {}",
                path.display()
            )));
        }
        Ok(())
    }

    fn apply_admin_system_dacl(dir: &Path) -> Result<(), UpdateError> {
        let sddl_wide = to_wide_null(OsStr::new(ADMIN_SYSTEM_ONLY_SDDL));
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `sddl_wide` is NUL-terminated UTF-16; `raw_sd` is freed below with `LocalFree`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_wide.as_ptr()),
                SDDL_REVISION_1,
                &mut raw_sd,
                None,
            )
        }
        .map_err(|e| {
            UpdateError::StageFailed(format!("failed to build protected staging DACL: {e}"))
        })?;

        struct SdGuard(PSECURITY_DESCRIPTOR);
        impl Drop for SdGuard {
            fn drop(&mut self) {
                if !self.0 .0.is_null() {
                    // SAFETY: Allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                    let _ = unsafe { LocalFree(HLOCAL(self.0 .0)) };
                }
            }
        }
        let _sd_guard = SdGuard(raw_sd);

        let mut dacl_present = windows::Win32::Foundation::BOOL(0);
        let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = windows::Win32::Foundation::BOOL(0);

        // SAFETY: `raw_sd` is a valid security descriptor owned by `_sd_guard`.
        unsafe {
            GetSecurityDescriptorDacl(
                raw_sd,
                &mut dacl_present,
                &mut dacl_ptr,
                &mut dacl_defaulted,
            )
        }
        .map_err(|e| UpdateError::StageFailed(format!("GetSecurityDescriptorDacl failed: {e}")))?;

        if !dacl_present.as_bool() || dacl_ptr.is_null() {
            return Err(UpdateError::StageFailed(
                "staging security descriptor did not contain a DACL".to_string(),
            ));
        }

        let mut path_wide = to_wide_null(dir.as_os_str());
        // SAFETY: `path_wide` is NUL-terminated UTF-16 and `dacl_ptr` points inside `raw_sd`.
        let status = unsafe {
            SetNamedSecurityInfoW(
                PWSTR(path_wide.as_mut_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(dacl_ptr),
                None,
            )
        };
        if status.is_err() {
            return Err(UpdateError::StageFailed(format!(
                "SetNamedSecurityInfoW failed on {}: {:?}",
                dir.display(),
                status
            )));
        }

        Ok(())
    }

    pub fn privileged_staging_dir() -> PathBuf {
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        program_data.join("Easy-Proxy").join("updates")
    }

    /// Stages a verified installer into `%ProgramData%\Easy-Proxy\updates` locked with a
    /// protected `SYSTEM` + `Administrators`-only DACL so unprivileged users cannot tamper with it.
    pub fn stage_verified_installer_privileged(
        version: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, UpdateError> {
        let dir = privileged_staging_dir();
        let parent = dir.parent().ok_or_else(|| {
            UpdateError::StageFailed("invalid privileged staging path".to_string())
        })?;
        std::fs::create_dir_all(&dir).map_err(|e| {
            UpdateError::StageFailed(format!("failed to create {}: {e}", dir.display()))
        })?;
        reject_if_reparse_point(parent)?;
        reject_if_reparse_point(&dir)?;
        apply_admin_system_dacl(&dir)?;
        write_unique_installer_file(&dir, version, bytes)
    }

    /// Stages a verified installer into `%LOCALAPPDATA%\Easy-Proxy\updates` for UAC fallback mode
    /// when no privileged service is connected.
    pub fn stage_verified_installer_user(
        version: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, UpdateError> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join("Easy-Proxy").join("updates");
        std::fs::create_dir_all(&dir).map_err(|e| {
            UpdateError::StageFailed(format!("failed to create {}: {e}", dir.display()))
        })?;
        reject_if_reparse_point(&dir)?;
        write_unique_installer_file(&dir, version, bytes)
    }

    /// Spawns a detached `cmd.exe` runner that waits ~1 second (allowing the pipe RPC reply
    /// and GUI exit to complete cleanly), executes the staged NSIS installer silently with
    /// `/S /UPDATE`, and deletes the staged `.exe` afterward.
    pub fn launch_staged_installer_silent(staged_exe: &Path) -> Result<u32, UpdateError> {
        let exe_str = staged_exe.to_str().ok_or_else(|| {
            UpdateError::InstallFailed("staged installer path is not valid UTF-8".to_string())
        })?;
        if exe_str.contains('"') || exe_str.contains('&') || exe_str.contains('|') {
            return Err(UpdateError::InstallFailed(
                "staged installer path contains unsafe shell characters".to_string(),
            ));
        }

        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let cmd_exe = sys_root.join("System32").join("cmd.exe");

        // `raw_arg` passes exact quoting to cmd.exe `/C` without Rust's CRT escaping mangling it.
        let raw_cmdline = format!(
            "/D /C \"ping -n 2 127.0.0.1 >nul & \"{exe_str}\" /S /UPDATE & del /F /Q \"{exe_str}\" >nul 2>&1\""
        );

        let spawn_with_flags = |flags: u32| {
            let mut cmd = Command::new(&cmd_exe);
            cmd.raw_arg(&raw_cmdline)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(flags);
            cmd.spawn()
        };

        let child = match spawn_with_flags(
            CREATE_NO_WINDOW.0 | DETACHED_PROCESS.0 | CREATE_BREAKAWAY_FROM_JOB.0,
        ) {
            Ok(c) => c,
            Err(err) => {
                warn!(
                    "detached installer spawn with CREATE_BREAKAWAY_FROM_JOB failed ({err}); retrying without breakaway"
                );
                spawn_with_flags(CREATE_NO_WINDOW.0 | DETACHED_PROCESS.0).map_err(|e| {
                    UpdateError::InstallFailed(format!("failed to spawn silent installer: {e}"))
                })?
            }
        };

        let pid = child.id();
        info!(pid, staged = %staged_exe.display(), "spawned detached silent NSIS updater");
        Ok(pid)
    }
}

#[cfg(windows)]
pub use win_stage::{
    launch_staged_installer_silent, privileged_staging_dir, stage_verified_installer_privileged,
    stage_verified_installer_user,
};

#[cfg(not(windows))]
pub fn stage_verified_installer_privileged(
    _version: &str,
    _bytes: &[u8],
) -> Result<PathBuf, UpdateError> {
    Err(UpdateError::InstallFailed(
        "Silent Windows NSIS updates are only supported on Windows.".to_string(),
    ))
}

#[cfg(not(windows))]
pub fn stage_verified_installer_user(
    _version: &str,
    _bytes: &[u8],
) -> Result<PathBuf, UpdateError> {
    Err(UpdateError::InstallFailed(
        "Windows NSIS updates are only supported on Windows.".to_string(),
    ))
}

#[cfg(not(windows))]
pub fn launch_staged_installer_silent(_staged_exe: &Path) -> Result<u32, UpdateError> {
    Err(UpdateError::InstallFailed(
        "Silent Windows NSIS updates are only supported on Windows.".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Official minisign-verify test vector (Ed25519 key + valid prehashed signature for `b"test"`).
    const TEST_MINISIGN_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const TEST_MINISIGN_VALID_SIG_FOR_TEST: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n",
        "trusted comment: timestamp:1633700835\tfile:test\tprehashed\n",
        "wLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ=="
    );

    #[test]
    fn compiled_public_key_decodes_cleanly() {
        let _pk = parse_public_key(compiled_public_key())
            .expect("bundled updater-pubkey.txt must decode as a valid minisign public key");
        // Verify a signature from a different key is strictly rejected.
        let err = verify_installer_signature(
            compiled_public_key(),
            TEST_MINISIGN_VALID_SIG_FOR_TEST,
            b"test",
        );
        assert!(matches!(err, Err(UpdateError::SignatureInvalid(_))));
    }

    #[test]
    fn download_url_allowlist_enforces_https_and_repo_prefix() {
        let good = "https://github.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/Easy-Proxy_0.2.0_x64-setup.exe";
        assert!(validate_initial_download_url(good).is_ok());

        for bad in [
            "http://github.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/Easy-Proxy_0.2.0_x64-setup.exe",
            "https://evil.example.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/setup.exe",
            "https://github.com/other-user/Easy-Proxy/releases/download/v0.2.0/setup.exe",
            "https://github.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/../../evil.exe",
            "https://github.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/script.bat",
            "https://user:pass@github.com/a-javadi/Easy-Proxy/releases/download/v0.2.0/setup.exe",
        ] {
            assert!(
                validate_initial_download_url(bad).is_err(),
                "expected URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn semver_parsing_accepts_optional_v_prefix() {
        assert_eq!(parse_semver("0.1.0").unwrap(), Version::new(0, 1, 0));
        assert_eq!(parse_semver("v0.2.3").unwrap(), Version::new(0, 2, 3));
        assert!(parse_semver("v0.2.0").unwrap() > parse_semver("0.1.0").unwrap());
        assert!(parse_semver("not-a-version").is_err());
    }

    #[test]
    fn verify_accepts_valid_raw_and_base64_signature_and_rejects_tampering() {
        // Raw 4-line minisign signature succeeds on exact payload.
        verify_installer_signature(
            TEST_MINISIGN_PUBKEY,
            TEST_MINISIGN_VALID_SIG_FOR_TEST,
            b"test",
        )
        .expect("valid raw minisign signature must verify");

        // Base64-wrapped signature (Tauri v2 latest.json format) also succeeds.
        let b64_sig =
            base64::engine::general_purpose::STANDARD.encode(TEST_MINISIGN_VALID_SIG_FOR_TEST);
        verify_installer_signature(TEST_MINISIGN_PUBKEY, &b64_sig, b"test")
            .expect("valid base64-wrapped minisign signature must verify");

        // 1-byte tampering fails strictly.
        assert!(matches!(
            verify_installer_signature(TEST_MINISIGN_PUBKEY, &b64_sig, b"tesT"),
            Err(UpdateError::SignatureInvalid(_))
        ));
    }

    #[tokio::test]
    async fn check_and_download_verify_valid_and_reject_tampered_releases() {
        let b64_sig =
            base64::engine::general_purpose::STANDARD.encode(TEST_MINISIGN_VALID_SIG_FOR_TEST);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let manifest_json = serde_json::json!({
            "version": "0.2.0",
            "notes": "Test release notes",
            "pub_date": "2026-12-16T12:00:00Z",
            "platforms": {
                "windows-x86_64": {
                    "url": format!("http://{bound}/setup.exe"),
                    "signature": b64_sig
                }
            }
        })
        .to_string();
        let manifest_clone = manifest_json.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let Ok(n) = stream.read(&mut req_buf).await else {
                    continue;
                };
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("GET /latest.json ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        manifest_clone.len(),
                        manifest_clone
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /setup.exe ") {
                    let payload = b"test";
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(payload).await;
                }
            }
        });

        let manifest_url = format!("http://{bound}/latest.json");

        // 1. Older current version sees update available.
        let info = check_for_update_inner(&manifest_url, "0.1.0", true, true)
            .await
            .unwrap();
        assert!(info.available);
        assert_eq!(info.latest_version.as_deref(), Some("0.2.0"));
        assert_eq!(info.notes.as_deref(), Some("Test release notes"));
        assert!(info.silent_supported);

        // 2. Same or newer current version refuses downgrade.
        let downgrade = download_and_verify_update_inner(
            &manifest_url,
            TEST_MINISIGN_PUBKEY,
            "0.2.0",
            None,
            true,
            |_| {},
        )
        .await;
        assert!(matches!(downgrade, Err(UpdateError::AlreadyLatest { .. })));

        // 3. Valid signature succeeds end-to-end and reports progress phases.
        let mut phases = Vec::new();
        let verified = download_and_verify_update_inner(
            &manifest_url,
            TEST_MINISIGN_PUBKEY,
            "0.1.0",
            Some("0.2.0"),
            true,
            |p| phases.push(p.phase),
        )
        .await
        .expect("valid signed payload must pass verification");
        assert_eq!(verified.version, "0.2.0");
        assert_eq!(verified.bytes, b"test");
        assert!(phases.contains(&UpdatePhase::Checking));
        assert!(phases.contains(&UpdatePhase::Downloading));
        assert!(phases.contains(&UpdatePhase::Verifying));

        // 4. Wrong public key strictly rejects the exact same payload.
        let wrong_key = download_and_verify_update_inner(
            &manifest_url,
            compiled_public_key(),
            "0.1.0",
            Some("0.2.0"),
            true,
            |_| {},
        )
        .await;
        assert!(matches!(wrong_key, Err(UpdateError::SignatureInvalid(_))));

        server_task.abort();
    }
}
