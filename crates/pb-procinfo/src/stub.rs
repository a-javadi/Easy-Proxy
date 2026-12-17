//! Non-Windows stub implementation so `pb-procinfo` compiles cleanly on Linux/macOS CI.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use pb_core::{NetworkAdapterInfo, ProcessTracker};

use crate::{ProcessEntry, ProcessSnapshot};

pub fn snapshot_processes() -> Vec<ProcessSnapshot> {
    Vec::new()
}

pub fn list_grouped_processes(_include_system: bool) -> Vec<ProcessEntry> {
    Vec::new()
}

pub fn list_network_adapters() -> Vec<NetworkAdapterInfo> {
    Vec::new()
}

pub fn resolve_network_adapter(_adapter_id: &str) -> Option<NetworkAdapterInfo> {
    None
}

pub fn lookup_tcp_pid(_local_port: u16, _remote: SocketAddr) -> Option<u32> {
    None
}

pub fn find_local_tcp_listener_pids(_ports: &[u16]) -> HashSet<u32> {
    HashSet::new()
}

pub fn find_local_tcp_listener_pids_by_port(_ports: &[u16]) -> HashMap<u16, HashSet<u32>> {
    HashMap::new()
}

pub fn is_elevated() -> bool {
    false
}

pub fn resolve_exe_display_name(exe_path: &str) -> String {
    crate::fallback_display_name(exe_path)
}

pub fn extract_exe_icon_data_url(_exe_path: &str) -> Option<String> {
    None
}

pub struct ProcessMonitor;

impl ProcessMonitor {
    pub fn start(_tracker: Arc<ProcessTracker>) -> Result<Self> {
        Ok(Self)
    }

    pub fn resolve_pid_now(&self, _pid: u32) {}

    pub fn stop(self) {}
}
