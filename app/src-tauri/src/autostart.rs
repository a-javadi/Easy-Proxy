//! Windows autostart via Task Scheduler (Section 13.1).
//!
//! AppRoute requires Administrator rights, and `HKCU\...\Run` entries cannot launch
//! elevated apps without a UAC prompt, so autostart is implemented as a Scheduled
//! Task named `AppRoute` (`schtasks.exe /SC ONLOGON /RL HIGHEST /F`).
//! We NEVER write the `Run` registry key.

/// Name of the Scheduled Task used for autostart.
pub const TASK_NAME: &str = "AppRoute";

#[cfg(windows)]
pub use imp::{is_enabled, set_enabled};

#[cfg(not(windows))]
pub use stub::{is_enabled, set_enabled};

/// Formats the `/TR` argument value for `schtasks.exe` so executable paths with
/// spaces are wrapped in literal quotes (`"\"<exe>\""` on the process command line).
#[cfg_attr(not(windows), allow(dead_code))]
fn format_task_run(exe_path: &str) -> String {
    let clean = exe_path.trim().trim_matches('"');
    format!("\"{clean}\"")
}

#[cfg(windows)]
mod imp {
    use tracing::info;

    use super::{format_task_run, TASK_NAME};
    use crate::commands::CommandError;
    use crate::sysutil::{current_exe_clean, hidden_command, output_text, run_capture};

    /// Returns `true` if the `AppRoute` Scheduled Task exists.
    pub fn is_enabled() -> bool {
        let mut cmd = hidden_command("schtasks.exe");
        cmd.args(["/Query", "/TN", TASK_NAME]);
        match run_capture(cmd, "AUTOSTART_FAILED") {
            Ok(out) => out.status.success(),
            Err(_) => false,
        }
    }

    /// Creates (or replaces) / deletes the `AppRoute` Scheduled Task.
    pub fn set_enabled(enabled: bool) -> Result<(), CommandError> {
        if enabled {
            create_task()
        } else {
            delete_task()
        }
    }

    fn create_task() -> Result<(), CommandError> {
        let exe = current_exe_clean().map_err(|e| CommandError::new("AUTOSTART_FAILED", e))?;
        let task_run = format_task_run(&exe);

        let mut cmd = hidden_command("schtasks.exe");
        cmd.args(["/Create", "/TN", TASK_NAME, "/TR"])
            .arg(&task_run)
            .args(["/SC", "ONLOGON", "/RL", "HIGHEST", "/F"]);

        let out = run_capture(cmd, "AUTOSTART_FAILED")?;
        if out.status.success() {
            info!("autostart scheduled task created");
            Ok(())
        } else {
            Err(map_schtasks_error(&output_text(&out)))
        }
    }

    fn delete_task() -> Result<(), CommandError> {
        if !is_enabled() {
            return Ok(());
        }
        let mut cmd = hidden_command("schtasks.exe");
        cmd.args(["/Delete", "/TN", TASK_NAME, "/F"]);
        let out = run_capture(cmd, "AUTOSTART_FAILED")?;
        if out.status.success() || !is_enabled() {
            info!("autostart scheduled task deleted");
            Ok(())
        } else {
            Err(map_schtasks_error(&output_text(&out)))
        }
    }

    fn map_schtasks_error(text: &str) -> CommandError {
        let lower = text.to_ascii_lowercase();
        if lower.contains("access is denied") || lower.contains("0x80070005") {
            CommandError::new(
                "NOT_ELEVATED",
                "Administrator privileges are required to change autostart.",
            )
        } else {
            CommandError::new("AUTOSTART_FAILED", format!("schtasks failed: {text}"))
        }
    }
}

#[cfg(not(windows))]
mod stub {
    use crate::commands::CommandError;

    pub fn is_enabled() -> bool {
        false
    }

    pub fn set_enabled(_enabled: bool) -> Result<(), CommandError> {
        Err(CommandError::new(
            "UNSUPPORTED_OS",
            "Autostart is only supported on Windows.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_run_wraps_exe_path_in_quotes() {
        assert_eq!(
            format_task_run(r"C:\Program Files\AppRoute\AppRoute.exe"),
            r#""C:\Program Files\AppRoute\AppRoute.exe""#
        );
        assert_eq!(
            format_task_run(r#"  "C:\AppRoute\AppRoute.exe"  "#),
            r#""C:\AppRoute\AppRoute.exe""#
        );
    }
}
