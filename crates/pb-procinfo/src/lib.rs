//! Process information, ETW-backed live `ProcessTracker` feeder, TCP socket owner lookup
//! (IPv4 + IPv6), and local proxy listener PID discovery for the loop guard (Section 10 & 10.1).

#[cfg(not(windows))]
mod stub;
#[cfg(windows)]
mod win;

#[cfg(not(windows))]
pub use stub::{
    extract_exe_icon_data_url, find_local_tcp_listener_pids, find_local_tcp_listener_pids_by_port,
    is_elevated, list_grouped_processes, list_network_adapters, lookup_tcp_pid,
    resolve_exe_display_name, resolve_network_adapter, snapshot_processes, ProcessMonitor,
};
#[cfg(windows)]
pub use win::{
    extract_exe_icon_data_url, find_local_tcp_listener_pids, find_local_tcp_listener_pids_by_port,
    is_elevated, list_grouped_processes, list_network_adapters, lookup_tcp_pid,
    resolve_exe_display_name, resolve_network_adapter, snapshot_processes, ProcessMonitor,
};

use serde::{Deserialize, Serialize};

/// Snapshot of a single running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: u32,
    pub creation_time: u64,
    pub exe_path: String,
    pub display_name: String,
}

/// UI-facing process entry grouped by normalized executable path (Section 10 & 11).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEntry {
    pub exe_path: String,
    pub display_name: String,
    pub pids: Vec<u32>,
    pub is_system: bool,
}

/// Returns `true` if `exe_path` belongs to standard Windows system directories (`\windows\`).
pub fn is_windows_system_exe(exe_path: &str) -> bool {
    let norm = pb_core::normalize_exe_path(exe_path);
    norm.starts_with(r"c:\windows\")
        || norm.contains(r"\windows\system32\")
        || norm.contains(r"\windows\syswow64\")
}

/// Extracts a clean display name fallback from an executable path (e.g. `Antigravity.exe` -> `Antigravity`).
pub fn fallback_display_name(exe_path: &str) -> String {
    let norm = exe_path.replace('/', "\\");
    let file = norm.rsplit('\\').next().unwrap_or(&norm);
    file.strip_suffix(".exe")
        .or_else(|| file.strip_suffix(".EXE"))
        .unwrap_or(file)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_exe_and_display_name_helpers() {
        assert!(is_windows_system_exe(r"C:\Windows\System32\svchost.exe"));
        assert!(!is_windows_system_exe(
            r"C:\Program Files\App\Antigravity.exe"
        ));
        assert_eq!(
            fallback_display_name(r"C:\Apps\Antigravity.exe"),
            "Antigravity"
        );
    }
}
