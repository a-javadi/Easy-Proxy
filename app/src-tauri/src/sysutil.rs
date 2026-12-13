//! Helpers for invoking Windows system tools (`schtasks.exe`, `netsh.exe`,
//! `explorer.exe`) without flashing a console window.

#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::process::{Command, Output};

#[cfg(windows)]
use crate::commands::CommandError;

/// `CREATE_NO_WINDOW` process creation flag: never allocate a console window.
#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Returns `%SystemRoot%` (falling back to `C:\Windows`).
#[cfg(windows)]
pub fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Absolute path of a binary in `%SystemRoot%\System32` (avoids PATH hijacking).
#[cfg(windows)]
pub fn system32_exe(name: &str) -> PathBuf {
    system_root().join("System32").join(name)
}

/// Absolute path to `%SystemRoot%\explorer.exe`.
#[cfg(windows)]
pub fn explorer_exe() -> PathBuf {
    system_root().join("explorer.exe")
}

/// Current executable path with any Windows `\\?\` verbatim prefix stripped.
pub fn current_exe_clean() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let s = exe.to_string_lossy().to_string();
    Ok(s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s))
}

/// Builds a `Command` for a System32 tool with `CREATE_NO_WINDOW` set.
#[cfg(windows)]
pub fn hidden_command(exe_name: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(system32_exe(exe_name));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Runs a prepared command, capturing output; maps spawn failures to `error_code`.
#[cfg(windows)]
pub fn run_capture(mut cmd: Command, error_code: &str) -> Result<Output, CommandError> {
    cmd.stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| CommandError::new(error_code, format!("failed to launch system tool: {e}")))
}

/// Human-readable combined stdout/stderr of a finished process (trimmed).
#[cfg(windows)]
pub fn output_text(out: &Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        s = stdout;
    } else if !stdout.is_empty() {
        s.push_str(" | ");
        s.push_str(&stdout);
    }
    s
}
