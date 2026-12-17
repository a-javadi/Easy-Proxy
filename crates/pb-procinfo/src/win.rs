//! Windows implementation of process enumeration, ETW live process tracking,
//! dual-stack TCP owner lookup, and local proxy listener discovery.
//!
//! All `unsafe` Win32 calls are isolated here with safety invariants documented.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::Result;
use base64::Engine as _;
use dashmap::DashMap;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceTrait, UserTrace};
use ferrisetw::EventRecord;
use pb_core::{normalize_exe_path, NetworkAdapterInfo, NetworkAdapterKind, ProcessTracker};
use tracing::{debug, info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, SelectObject, BITMAP,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HGDIOBJ,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetExtendedTcpTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
    IP_ADAPTER_ADDRESSES_LH, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, QueryDosDeviceW, VerQueryValueW,
    FILE_FLAGS_AND_ATTRIBUTES,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

use crate::{fallback_display_name, is_windows_system_exe, ProcessEntry, ProcessSnapshot};

/// Microsoft-Windows-Kernel-Process ETW provider GUID.
const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const ETW_EVENT_PROCESS_START: u16 = 1;
const ETW_EVENT_PROCESS_STOP: u16 = 2;
/// Keyword WINEVENT_KEYWORD_PROCESS = 0x10 (limits ETW stream strictly to process start/stop).
const ETW_KEYWORD_PROCESS: u64 = 0x10;

/// Takes a point-in-time snapshot of accessible running processes via Toolhelp32 + `QueryFullProcessImageNameW`.
pub fn snapshot_processes() -> Vec<ProcessSnapshot> {
    // SAFETY: `CreateToolhelp32Snapshot` returns a handle closed unconditionally below.
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };
    if snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };

    let mut results = Vec::new();
    // SAFETY: `snap` is a valid Toolhelp snapshot and `entry.dwSize` is initialized.
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            let pid = entry.th32ProcessID;
            let parent_pid = entry.th32ParentProcessID;
            if pid != 0 && pid != 4 {
                if let Some((exe_path, creation_time, _)) = query_pid_info(pid) {
                    let display_name = fallback_display_name(&exe_path);
                    results.push(ProcessSnapshot {
                        pid,
                        parent_pid,
                        creation_time,
                        exe_path,
                        display_name,
                    });
                }
            }
            // SAFETY: `snap` is valid and `entry` is initialized.
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }

    // SAFETY: `snap` was returned by `CreateToolhelp32Snapshot` and is not used afterwards.
    let _ = unsafe { CloseHandle(snap) };
    results.sort_by_key(|p| p.creation_time);
    results
}

/// Returns running processes grouped by normalized executable path (for GUI picker, Section 10).
pub fn list_grouped_processes(include_system: bool) -> Vec<ProcessEntry> {
    let snaps = snapshot_processes();
    let mut grouped: BTreeMap<String, ProcessEntry> = BTreeMap::new();

    for p in snaps {
        let is_sys = is_windows_system_exe(&p.exe_path);
        if is_sys && !include_system {
            continue;
        }
        let norm = normalize_exe_path(&p.exe_path);
        grouped
            .entry(norm)
            .and_modify(|e| e.pids.push(p.pid))
            .or_insert_with(|| ProcessEntry {
                display_name: display_name_for_exe(&p.exe_path),
                exe_path: p.exe_path,
                pids: vec![p.pid],
                is_system: is_sys,
            });
    }
    grouped.into_values().collect()
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

type FnNtQueryInformationProcess = unsafe extern "system" fn(
    windows::Win32::Foundation::HANDLE,
    u32,
    *mut std::ffi::c_void,
    u32,
    *mut u32,
) -> i32;

fn nt_query_parent_pid(handle: windows::Win32::Foundation::HANDLE) -> Option<u32> {
    static FN_PTR: OnceLock<Option<FnNtQueryInformationProcess>> = OnceLock::new();
    let func = (*FN_PTR.get_or_init(|| {
        // SAFETY: `ntdll.dll` is permanently loaded in every Windows process.
        unsafe {
            let lib = libloading::Library::new("ntdll.dll").ok()?;
            let sym: libloading::Symbol<'_, FnNtQueryInformationProcess> =
                lib.get(b"NtQueryInformationProcess\0").ok()?;
            let ptr = *sym;
            std::mem::forget(lib);
            Some(ptr)
        }
    }))?;

    let mut pbi = ProcessBasicInformation {
        exit_status: 0,
        peb_base_address: 0,
        affinity_mask: 0,
        base_priority: 0,
        unique_process_id: 0,
        inherited_from_unique_process_id: 0,
    };
    let mut ret_len: u32 = 0;
    // ProcessBasicInformation == 0
    // SAFETY: `handle` is valid and `pbi` matches `PROCESS_BASIC_INFORMATION` on x64 Windows.
    let status = unsafe {
        func(
            handle,
            0,
            std::ptr::addr_of_mut!(pbi).cast(),
            u32::try_from(std::mem::size_of::<ProcessBasicInformation>()).ok()?,
            &mut ret_len,
        )
    };
    if status == 0 {
        u32::try_from(pbi.inherited_from_unique_process_id)
            .ok()
            .filter(|&p| p != 0)
    } else {
        None
    }
}

/// Queries executable path, creation timestamp (100ns FILETIME ticks), and parent PID in a single
/// fast `OpenProcess` call (no Toolhelp snapshot needed!).
pub fn query_pid_info(pid: u32) -> Option<(String, u64, Option<u32>)> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: Handle opened with `PROCESS_QUERY_LIMITED_INFORMATION` and closed before return.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;

    let mut buf = vec![0u16; 512];
    let mut len = u32::try_from(buf.len()).unwrap_or(512);
    // SAFETY: `handle` is valid and `buf` holds `len` UTF-16 code units.
    let name_ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };

    let mut ct = FILETIME::default();
    let mut et = FILETIME::default();
    let mut kt = FILETIME::default();
    let mut ut = FILETIME::default();
    // SAFETY: `handle` is valid and all four `FILETIME` out-pointers are valid stack structs.
    let time_ok = unsafe { GetProcessTimes(handle, &mut ct, &mut et, &mut kt, &mut ut) };

    let parent_pid = nt_query_parent_pid(handle);

    // SAFETY: `handle` is closed once and never used afterwards.
    let _ = unsafe { CloseHandle(handle) };

    if name_ok.is_err() || len == 0 {
        return None;
    }
    let exe = String::from_utf16_lossy(&buf[..usize::try_from(len).unwrap_or(0)]);
    let creation_time = if time_ok.is_ok() {
        (u64::from(ct.dwHighDateTime) << 32) | u64::from(ct.dwLowDateTime)
    } else {
        1
    };
    Some((exe, creation_time, parent_pid))
}

/// Reads `FileDescription` from the executable's version resource, falling back to filename.
pub fn display_name_for_exe(exe_path: &str) -> String {
    if let Some(desc) = query_file_description(exe_path) {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    fallback_display_name(exe_path)
}

fn query_file_description(exe_path: &str) -> Option<String> {
    let wide: Vec<u16> = OsStr::new(exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut dummy: u32 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&mut dummy)) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return None;
    }
    let mut data = vec![0u8; usize::try_from(size).ok()?];
    // SAFETY: `data` has capacity `size` bytes.
    unsafe { GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, data.as_mut_ptr().cast()) }
        .ok()?;

    // Query translation table (`\VarFileInfo\Translation`) to locate lang/codepage.
    let trans_sub: Vec<u16> = OsStr::new(r"\VarFileInfo\Translation")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let (lang, cp) = {
        // SAFETY: `data` holds a valid version info block; `trans_sub` is NUL-terminated.
        let ok = unsafe {
            VerQueryValueW(
                data.as_ptr().cast(),
                PCWSTR(trans_sub.as_ptr()),
                &mut ptr,
                &mut len,
            )
        };
        if ok.as_bool() && !ptr.is_null() && len >= 4 {
            // SAFETY: `ptr` points to at least 2 `u16` values inside `data`.
            let words = unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), 2) };
            (words[0], words[1])
        } else {
            (0x0409u16, 0x04B0u16) // en-US Unicode fallback
        }
    };

    let sub_key = format!(r"\StringFileInfo\{lang:04x}{cp:04x}\FileDescription");
    let sub_wide: Vec<u16> = OsStr::new(&sub_key)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    ptr = std::ptr::null_mut();
    len = 0;
    // SAFETY: `data` is a valid version info block; `sub_wide` is NUL-terminated.
    let ok = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            PCWSTR(sub_wide.as_ptr()),
            &mut ptr,
            &mut len,
        )
    };
    if !ok.as_bool() || ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: `ptr` points to `len` UTF-16 code units (including NUL terminator) inside `data`.
    let utf16 =
        unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), usize::try_from(len).ok()?) };
    let end = utf16.iter().position(|&c| c == 0).unwrap_or(utf16.len());
    Some(String::from_utf16_lossy(&utf16[..end]))
}

/// Fallback PID lookup for IPv4 or IPv6 outbound TCP sockets via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`.
pub fn lookup_tcp_pid(local_port: u16, remote: SocketAddr) -> Option<u32> {
    match remote {
        SocketAddr::V4(v4) => lookup_tcp_v4_pid(local_port, *v4.ip(), v4.port()),
        SocketAddr::V6(v6) => lookup_tcp_v6_pid(local_port, *v6.ip(), v6.port()),
    }
}

fn lookup_tcp_v4_pid(local_port: u16, remote_ip: Ipv4Addr, remote_port: u16) -> Option<u32> {
    let (buf, buf_size) = fetch_tcp_table(u32::from(AF_INET.0), TCP_TABLE_OWNER_PID_ALL)?;
    let header_size = std::mem::size_of::<u32>();
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    if buf_size < header_size {
        return None;
    }

    // SAFETY: `buf` is 4-byte aligned and starts with `MIB_TCPTABLE_OWNER_PID`.
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let num_entries = usize::try_from(unsafe { (*table_ptr).dwNumEntries }).ok()?;
    let count = num_entries.min((buf_size - header_size) / row_size);
    // SAFETY: `count` rows fit inside `buf_size`.
    let rows =
        unsafe { std::slice::from_raw_parts(std::ptr::addr_of!((*table_ptr).table[0]), count) };

    let target_remote_be = u32::from_ne_bytes(remote_ip.octets());
    let mut port_fallback = None;
    for row in rows {
        let lp = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        if lp != local_port {
            continue;
        }
        let rp = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        if row.dwRemoteAddr == target_remote_be && rp == remote_port {
            return Some(row.dwOwningPid);
        }
        if port_fallback.is_none() {
            port_fallback = Some(row.dwOwningPid);
        }
    }
    port_fallback
}

fn lookup_tcp_v6_pid(local_port: u16, remote_ip: Ipv6Addr, remote_port: u16) -> Option<u32> {
    let (buf, buf_size) = fetch_tcp_table(u32::from(AF_INET6.0), TCP_TABLE_OWNER_PID_ALL)?;
    let header_size = std::mem::size_of::<u32>();
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    if buf_size < header_size {
        return None;
    }

    // SAFETY: `buf` is 4-byte aligned and starts with `MIB_TCP6TABLE_OWNER_PID`.
    let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
    let num_entries = usize::try_from(unsafe { (*table_ptr).dwNumEntries }).ok()?;
    let count = num_entries.min((buf_size - header_size) / row_size);
    // SAFETY: `count` rows fit inside `buf_size`.
    let rows =
        unsafe { std::slice::from_raw_parts(std::ptr::addr_of!((*table_ptr).table[0]), count) };

    let target_octets = remote_ip.octets();
    let mut port_fallback = None;
    for row in rows {
        let lp = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        if lp != local_port {
            continue;
        }
        let rp = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        if row.ucRemoteAddr == target_octets && rp == remote_port {
            return Some(row.dwOwningPid);
        }
        if port_fallback.is_none() {
            port_fallback = Some(row.dwOwningPid);
        }
    }
    port_fallback
}

/// Discovers PIDs currently listening on any of the given local proxy TCP ports (IPv4 + IPv6).
/// Used by the RuleEngine loop guard (Section 7 rule 1 & Scenario S6).
pub fn find_local_tcp_listener_pids(ports: &[u16]) -> HashSet<u32> {
    let mut pids = HashSet::new();
    for port_pids in find_local_tcp_listener_pids_by_port(ports).into_values() {
        pids.extend(port_pids);
    }
    pids
}

/// Discovers local TCP listener PIDs grouped by listening port (IPv4 + IPv6 loopback/unspecified).
pub fn find_local_tcp_listener_pids_by_port(ports: &[u16]) -> HashMap<u16, HashSet<u32>> {
    let mut by_port: HashMap<u16, HashSet<u32>> = HashMap::new();
    if ports.is_empty() {
        return by_port;
    }
    let port_set: HashSet<u16> = ports.iter().copied().collect();

    // IPv4 listeners
    if let Some((buf, buf_size)) =
        fetch_tcp_table(u32::from(AF_INET.0), TCP_TABLE_OWNER_PID_LISTENER)
    {
        let header_size = std::mem::size_of::<u32>();
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        if buf_size >= header_size {
            // SAFETY: `buf` starts with `MIB_TCPTABLE_OWNER_PID`.
            let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
            if let Ok(num) = usize::try_from(unsafe { (*table_ptr).dwNumEntries }) {
                let count = num.min((buf_size - header_size) / row_size);
                // SAFETY: `count` rows fit inside `buf_size`.
                let rows = unsafe {
                    std::slice::from_raw_parts(std::ptr::addr_of!((*table_ptr).table[0]), count)
                };
                for row in rows {
                    let lp = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port_set.contains(&lp) {
                        let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                        if (ip.is_loopback() || ip.is_unspecified())
                            && row.dwOwningPid != 0
                            && row.dwOwningPid != 4
                        {
                            by_port.entry(lp).or_default().insert(row.dwOwningPid);
                        }
                    }
                }
            }
        }
    }

    // IPv6 listeners
    if let Some((buf, buf_size)) =
        fetch_tcp_table(u32::from(AF_INET6.0), TCP_TABLE_OWNER_PID_LISTENER)
    {
        let header_size = std::mem::size_of::<u32>();
        let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        if buf_size >= header_size {
            // SAFETY: `buf` starts with `MIB_TCP6TABLE_OWNER_PID`.
            let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
            if let Ok(num) = usize::try_from(unsafe { (*table_ptr).dwNumEntries }) {
                let count = num.min((buf_size - header_size) / row_size);
                // SAFETY: `count` rows fit inside `buf_size`.
                let rows = unsafe {
                    std::slice::from_raw_parts(std::ptr::addr_of!((*table_ptr).table[0]), count)
                };
                for row in rows {
                    let lp = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port_set.contains(&lp) {
                        let ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
                        if (ip.is_loopback() || ip.is_unspecified())
                            && row.dwOwningPid != 0
                            && row.dwOwningPid != 4
                        {
                            by_port.entry(lp).or_default().insert(row.dwOwningPid);
                        }
                    }
                }
            }
        }
    }

    by_port
}

fn fetch_tcp_table(
    af: u32,
    class: windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_CLASS,
) -> Option<(Vec<u32>, usize)> {
    let mut size: u32 = 0;
    // SAFETY: Standard Win32 sizing query.
    let ret = unsafe { GetExtendedTcpTable(None, &mut size, false, af, class, 0) };
    if ret != ERROR_INSUFFICIENT_BUFFER.0 && ret != NO_ERROR.0 {
        return None;
    }
    if size == 0 {
        return None;
    }
    let alloc_bytes = usize::try_from(size).ok()?.saturating_add(4096);
    let mut buf = vec![0u32; alloc_bytes.div_ceil(std::mem::size_of::<u32>())];
    let mut buf_size = u32::try_from(buf.len() * std::mem::size_of::<u32>()).ok()?;
    // SAFETY: `buf` is 4-byte aligned and holds `buf_size` bytes.
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut buf_size,
            false,
            af,
            class,
            0,
        )
    };
    if ret != NO_ERROR.0 {
        return None;
    }
    Some((buf, usize::try_from(buf_size).ok()?))
}

/// Live Windows process monitor feeding `pb_core::ProcessTracker` (Section 10.1).
///
/// Strategy:
/// 1. Initial Toolhelp snapshot populates all currently running processes in creation-time order.
/// 2. Live ETW trace (`Microsoft-Windows-Kernel-Process`) delivers immediate process start/stop
///    events (ensuring orphaned children inherit rules even if the parent exits within milliseconds).
/// 3. Periodic Toolhelp reconciler (500ms if ETW failed, 3s if ETW is active) guarantees zero drift.
/// 4. On-demand `resolve_pid_now(pid)` resolves any brand-new PID immediately if a SYN beat ETW.
pub struct ProcessMonitor {
    tracker: Arc<ProcessTracker>,
    stop_flag: Arc<AtomicBool>,
    etw_trace: Option<UserTrace>,
    etw_thread: Option<JoinHandle<()>>,
    poll_thread: Option<JoinHandle<()>>,
}

impl ProcessMonitor {
    pub fn start(tracker: Arc<ProcessTracker>) -> Result<Self> {
        // 1. Initial snapshot in creation-time order
        let initial = snapshot_processes();
        let initial_count = initial.len();
        let mut live_known: HashMap<u32, u64> = HashMap::with_capacity(initial_count);
        for p in initial {
            tracker.on_process_start(p.pid, p.creation_time, Some(p.parent_pid), &p.exe_path);
            live_known.insert(p.pid, p.creation_time);
        }
        info!(
            processes = initial_count,
            "ProcessTracker initial snapshot loaded"
        );

        let stop_flag = Arc::new(AtomicBool::new(false));

        // 2. Try starting ETW `Microsoft-Windows-Kernel-Process` trace
        let (etw_trace, etw_thread, etw_active) = match start_etw_trace(Arc::clone(&tracker)) {
            Ok((trace, handle)) => {
                info!("ETW Microsoft-Windows-Kernel-Process live monitor started");
                (Some(trace), Some(handle), true)
            }
            Err(err) => {
                warn!(error = %err, "ETW process monitor unavailable; falling back to 500ms Toolhelp polling");
                (None, None, false)
            }
        };

        // 3. Reconciler/fallback polling thread
        let poll_interval = if etw_active {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(500)
        };
        let tracker_poll = Arc::clone(&tracker);
        let stop_poll = Arc::clone(&stop_flag);
        let poll_thread = thread::Builder::new()
            .name("pb-proc-reconcile".into())
            .spawn(move || {
                let mut known = live_known;
                while !stop_poll.load(Ordering::Acquire) {
                    thread::sleep(poll_interval);
                    if stop_poll.load(Ordering::Acquire) {
                        break;
                    }
                    let snaps = snapshot_processes();
                    let mut seen: HashMap<u32, u64> = HashMap::with_capacity(snaps.len());
                    for p in snaps {
                        seen.insert(p.pid, p.creation_time);
                        if known.get(&p.pid) != Some(&p.creation_time) {
                            tracker_poll.on_process_start(
                                p.pid,
                                p.creation_time,
                                Some(p.parent_pid),
                                &p.exe_path,
                            );
                        }
                    }
                    for (pid, ct) in &known {
                        if seen.get(pid) != Some(ct) {
                            tracker_poll.on_process_exit(*pid, *ct);
                        }
                    }
                    known = seen;
                }
            })?;

        Ok(Self {
            tracker,
            stop_flag,
            etw_trace,
            etw_thread,
            poll_thread: Some(poll_thread),
        })
    }

    /// Synchronously resolves a PID on demand (off the NETWORK packet hot path!) if a very fast
    /// new process connected before ETW delivered its `ProcessStart` event.
    /// Also resolves any missing live parent (up to depth 4) so child inheritance works immediately.
    pub fn resolve_pid_now(&self, pid: u32) {
        self.resolve_pid_depth(pid, 4);
    }

    fn resolve_pid_depth(&self, pid: u32, depth: u8) {
        if pid == 0 || pid == 4 || self.tracker.is_known(pid) {
            return;
        }
        let Some((exe, ct, ppid)) = query_pid_info(pid) else {
            // Protected/system/inaccessible process: cache negatively so we never re-query it!
            self.tracker.mark_inaccessible(pid);
            return;
        };
        if depth > 0 {
            if let Some(p) = ppid {
                if p != 0 && p != 4 && p != pid && !self.tracker.is_known(p) {
                    self.resolve_pid_depth(p, depth - 1);
                }
            }
        }
        self.tracker.on_process_start(pid, ct, ppid, &exe);
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(trace) = self.etw_trace.take() {
            let _ = trace.stop();
        }
        if let Some(t) = self.etw_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.poll_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ProcessMonitor {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn start_etw_trace(tracker: Arc<ProcessTracker>) -> Result<(UserTrace, JoinHandle<()>)> {
    let device_map = Arc::new(build_dos_device_map());
    let tracker_cb = Arc::clone(&tracker);
    let provider = Provider::by_guid(KERNEL_PROCESS_GUID)
        .any(ETW_KEYWORD_PROCESS)
        .add_callback(
            move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let event_id = record.event_id();
                if event_id != ETW_EVENT_PROCESS_START && event_id != ETW_EVENT_PROCESS_STOP {
                    return;
                }
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let Ok(pid) = parser.try_parse::<u32>("ProcessID") else {
                    return;
                };
                if pid == 0 || pid == 4 {
                    return;
                }

                if event_id == ETW_EVENT_PROCESS_START {
                    let parent_pid = parser
                        .try_parse::<u32>("ParentProcessID")
                        .ok()
                        .filter(|&p| p != 0)
                        .or_else(|| {
                            let creator = record.process_id();
                            if creator != 0 && creator != pid {
                                Some(creator)
                            } else {
                                None
                            }
                        });

                    if let Some((exe, ct, nt_ppid)) = query_pid_info(pid) {
                        tracker_cb.on_process_start(pid, ct, parent_pid.or(nt_ppid), &exe);
                        debug!(pid, ?parent_pid, exe = %exe, "ETW ProcessStart (live)");
                    } else if let Ok(nt_img) = parser.try_parse::<String>("ImageName") {
                        let win_path = nt_device_path_to_win32(&nt_img, &device_map);
                        let ct = parser
                            .try_parse::<u64>("CreateTime")
                            .ok()
                            .filter(|&t| t > 0)
                            .unwrap_or(1);
                        tracker_cb.on_process_start(pid, ct, parent_pid, &win_path);
                        debug!(pid, ?parent_pid, exe = %win_path, "ETW ProcessStart (exited fallback)");
                    }
                } else if event_id == ETW_EVENT_PROCESS_STOP {
                    if let Some(existing) = tracker_cb.lookup(pid) {
                        tracker_cb.on_process_exit(pid, existing.key.creation_time);
                        debug!(pid, "ETW ProcessStop");
                    } else {
                        tracker_cb.clear_inaccessible(pid);
                    }
                }
            },
        )
        .build();

    let session_name = format!("Easy-Proxy-ProcMon-{}", std::process::id());
    let (mut trace, handle) = UserTrace::new()
        .named(session_name)
        .enable(provider)
        .start()
        .map_err(|e| anyhow::anyhow!("ferrisetw UserTrace::start failed: {e:?}"))?;

    let join = thread::Builder::new()
        .name("pb-etw-process".into())
        .spawn(move || {
            let _ = UserTrace::process_from_handle(handle);
        })?;

    let _ = &mut trace;
    Ok((trace, join))
}

/// Builds a map of NT device prefixes (e.g. `\Device\HarddiskVolume3`) to Win32 drive letters (`C:`).
fn build_dos_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = OsStr::new(&drive)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated and `buf` holds UTF-16 output.
        let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if len > 0 {
            let end = buf
                .iter()
                .take(usize::try_from(len).unwrap_or(0))
                .position(|&c| c == 0)
                .unwrap_or(0);
            if end > 0 {
                let nt_prefix = String::from_utf16_lossy(&buf[..end]).to_ascii_lowercase();
                map.push((nt_prefix, drive));
            }
        }
    }
    map.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    map
}

fn nt_device_path_to_win32(nt_path: &str, device_map: &[(String, String)]) -> String {
    let lower = nt_path.to_ascii_lowercase();
    for (prefix, drive) in device_map {
        if lower.starts_with(prefix) {
            let rest = &nt_path[prefix.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{drive}{rest}");
            }
        }
    }
    nt_path.to_string()
}

/// Returns `true` if the current process is running with elevated (Administrator) privileges.
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is closed before returning.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned: u32 = 0;
    // SAFETY: `elevation` is properly sized for `TokenElevation`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4),
            &mut returned,
        )
    }
    .is_ok();
    // SAFETY: `token` was opened by `OpenProcessToken`.
    let _ = unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

/// Resolves a human-friendly display name for an executable path using its PE version info
/// (`FileDescription`), falling back to the filename stem.
pub fn resolve_exe_display_name(exe_path: &str) -> String {
    query_file_description(exe_path).unwrap_or_else(|| fallback_display_name(exe_path))
}

fn icon_cache() -> &'static DashMap<String, Option<String>> {
    static CACHE: OnceLock<DashMap<String, Option<String>>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// Extracts the shell icon for `exe_path`, encodes it as a 32-bit RGBA PNG data URL
/// (`data:image/png;base64,...`), and caches the result in memory.
pub fn extract_exe_icon_data_url(exe_path: &str) -> Option<String> {
    let key = normalize_exe_path(exe_path);
    if let Some(cached) = icon_cache().get(&key) {
        return cached.value().clone();
    }
    let extracted = extract_exe_icon_uncached(exe_path);
    icon_cache().insert(key, extracted.clone());
    extracted
}

fn extract_exe_icon_uncached(exe_path: &str) -> Option<String> {
    let wide: Vec<u16> = OsStr::new(exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut shfi = SHFILEINFOW::default();
    // SAFETY: `wide` is NUL-terminated and `shfi` has exact `SHFILEINFOW` size.
    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut shfi),
            u32::try_from(std::mem::size_of::<SHFILEINFOW>()).ok()?,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res == 0 || shfi.hIcon.0.is_null() {
        return None;
    }
    let icon = shfi.hIcon;
    let data_url = hicon_to_png_data_url(icon);
    // SAFETY: `icon` was allocated by `SHGetFileInfoW` with `SHGFI_ICON`.
    let _ = unsafe { DestroyIcon(icon) };
    data_url
}

fn hicon_to_png_data_url(icon: HICON) -> Option<String> {
    let mut info = ICONINFO::default();
    // SAFETY: `icon` is a valid `HICON`; any returned bitmaps are deleted unconditionally below.
    unsafe { GetIconInfo(icon, &mut info) }.ok()?;

    let result = (|| -> Option<String> {
        let color_bmp: HBITMAP = info.hbmColor;
        if color_bmp.0.is_null() {
            return None;
        }
        let mut bm = BITMAP::default();
        // SAFETY: `color_bmp` is a valid `HBITMAP`.
        let got = unsafe {
            GetObjectW(
                HGDIOBJ(color_bmp.0),
                i32::try_from(std::mem::size_of::<BITMAP>()).ok()?,
                Some((&mut bm as *mut BITMAP).cast()),
            )
        };
        if got == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 || bm.bmWidth > 512 || bm.bmHeight > 512
        {
            return None;
        }
        let width = u32::try_from(bm.bmWidth).ok()?;
        let height = u32::try_from(bm.bmHeight).ok()?;

        // SAFETY: Compatible memory DC for `GetDIBits`, deleted unconditionally below.
        let hdc = unsafe { CreateCompatibleDC(None) };
        if hdc.0.is_null() {
            return None;
        }

        let rgba = (|| -> Option<Vec<u8>> {
            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).ok()?,
                    biWidth: bm.bmWidth,
                    biHeight: -bm.bmHeight, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let pixel_count = usize::try_from(width)
                .ok()?
                .checked_mul(usize::try_from(height).ok()?)?;
            let mut bgra = vec![0u8; pixel_count.checked_mul(4)?];

            // SAFETY: `hdc` and `color_bmp` are valid; `bgra` holds `width * height * 4` bytes.
            let old = unsafe { SelectObject(hdc, HGDIOBJ(color_bmp.0)) };
            let scanlines = unsafe {
                GetDIBits(
                    hdc,
                    color_bmp,
                    0,
                    height,
                    Some(bgra.as_mut_ptr().cast()),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            };
            let _ = unsafe { SelectObject(hdc, old) };
            if scanlines == 0 {
                return None;
            }

            // Detect legacy icons whose 32-bit color bitmap has zeroed alpha channel; apply mask if present.
            let has_alpha = bgra.as_chunks::<4>().0.iter().any(|px| px[3] != 0);
            if !has_alpha && !info.hbmMask.0.is_null() {
                let mut mask_bgra = vec![0u8; pixel_count * 4];
                // SAFETY: `info.hbmMask` is valid; reading as 32-bit top-down DIB.
                let mask_lines = unsafe {
                    GetDIBits(
                        hdc,
                        info.hbmMask,
                        0,
                        height,
                        Some(mask_bgra.as_mut_ptr().cast()),
                        &mut bmi,
                        DIB_RGB_COLORS,
                    )
                };
                if mask_lines > 0 {
                    for (px, m) in bgra
                        .as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .zip(mask_bgra.as_chunks::<4>().0.iter())
                    {
                        // Mask bit 0 (black) = opaque pixel, bit 1 (white) = transparent pixel.
                        px[3] = if m[0] == 0 { 255 } else { 0 };
                    }
                } else {
                    for px in bgra.as_chunks_mut::<4>().0 {
                        px[3] = 255;
                    }
                }
            }

            // Convert BGRA -> RGBA for PNG encoder.
            for px in bgra.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
            }
            Some(bgra)
        })();

        // SAFETY: `hdc` was created by `CreateCompatibleDC`.
        let _ = unsafe { DeleteDC(hdc) };

        let rgba = rgba?;
        let mut png_bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&rgba).ok()?;
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
        Some(format!("data:image/png;base64,{b64}"))
    })();

    // SAFETY: `GetIconInfo` creates new bitmaps that caller must delete.
    if !info.hbmColor.0.is_null() {
        let _ = unsafe { DeleteObject(HGDIOBJ(info.hbmColor.0)) };
    }
    if !info.hbmMask.0.is_null() {
        let _ = unsafe { DeleteObject(HGDIOBJ(info.hbmMask.0)) };
    }
    result
}

/// Enumerates Windows network adapters (`GetAdaptersAddresses`) suitable for UI display
/// and outbound interface binding.
pub fn list_network_adapters() -> Vec<NetworkAdapterInfo> {
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;

    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = Vec::new();

    for _ in 0..4 {
        buf.resize(size as usize, 0);
        // SAFETY: `buf` is at least `size` writable bytes; `GetAdaptersAddresses` writes linked
        // `IP_ADAPTER_ADDRESSES_LH` nodes aligned within `buf`.
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut size,
            )
        };
        if ret == NO_ERROR.0 {
            break;
        }
        if ret != ERROR_BUFFER_OVERFLOW.0 {
            warn!(error = ret, "GetAdaptersAddresses failed");
            return Vec::new();
        }
    }

    if buf.is_empty() || size == 0 {
        return Vec::new();
    }

    let mut adapters = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    while !cur.is_null() {
        // SAFETY: Every pointer in the linked list returned by `GetAdaptersAddresses` resides inside `buf`.
        let aa = unsafe { &*cur };
        cur = aa.Next;

        if aa.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }

        let id = unsafe {
            if aa.AdapterName.0.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(aa.AdapterName.0.cast())
                    .to_string_lossy()
                    .trim()
                    .to_string()
            }
        };
        if id.is_empty() {
            continue;
        }

        let name = unsafe { pwstr_to_string(aa.FriendlyName) };
        let description = unsafe { pwstr_to_string(aa.Description) };
        if name.is_empty() {
            continue;
        }

        let mut v4_list: Vec<Ipv4Addr> = Vec::new();
        let mut v6_list: Vec<Ipv6Addr> = Vec::new();
        let mut ucast = aa.FirstUnicastAddress;
        while !ucast.is_null() {
            // SAFETY: Linked list inside `buf`.
            let ua = unsafe { &*ucast };
            ucast = ua.Next;
            if let Some(ip) =
                unsafe { sockaddr_to_ip(ua.Address.lpSockaddr, ua.Address.iSockaddrLength) }
            {
                match ip {
                    IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => v4_list.push(v4),
                    IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified() => v6_list.push(v6),
                    _ => {}
                }
            }
        }
        v4_list.sort_by_key(|ip| ip.is_link_local());
        v6_list.sort_by_key(|ip| ip.is_unicast_link_local());
        v4_list.dedup();
        v6_list.dedup();

        let mut gateways: Vec<String> = Vec::new();
        let mut gw = aa.FirstGatewayAddress;
        while !gw.is_null() {
            // SAFETY: Linked list inside `buf`.
            let g = unsafe { &*gw };
            gw = g.Next;
            if let Some(ip) =
                unsafe { sockaddr_to_ip(g.Address.lpSockaddr, g.Address.iSockaddrLength) }
            {
                if !ip.is_unspecified() {
                    let s = ip.to_string();
                    if !gateways.contains(&s) {
                        gateways.push(s);
                    }
                }
            }
        }

        let desc_lower = description.to_ascii_lowercase();
        let name_lower = name.to_ascii_lowercase();
        let looks_virtual = matches!(
            aa.IfType,
            IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL | IF_TYPE_PPP
        ) || [
            "tap-",
            "tap ",
            "tun",
            "sing-tun",
            "wireguard",
            "wintun",
            "openvpn",
            "tailscale",
            "zerotier",
            "virtual",
            "vmware",
            "virtualbox",
            "hyper-v",
            "vethernet",
            "npcap",
            "miniport",
            "kernel debug",
            "teredo",
            "isatap",
            "6to4",
        ]
        .iter()
        .any(|pat| desc_lower.contains(pat) || name_lower.contains(pat));

        let is_os_pseudo_miniport = [
            "wi-fi direct virtual",
            "kernel debug",
            "wan miniport",
            "teredo",
            "isatap",
            "6to4",
            "npcap loopback",
        ]
        .iter()
        .any(|pat| desc_lower.contains(pat));

        let has_routable_v4 = v4_list.iter().any(|ip| !ip.is_link_local());
        if is_os_pseudo_miniport && gateways.is_empty() && !has_routable_v4 {
            continue;
        }

        let kind = if looks_virtual {
            NetworkAdapterKind::Virtual
        } else if aa.IfType == IF_TYPE_IEEE80211 {
            NetworkAdapterKind::Wifi
        } else if aa.IfType == IF_TYPE_ETHERNET_CSMACD {
            NetworkAdapterKind::Ethernet
        } else {
            NetworkAdapterKind::Other
        };

        // SAFETY: Reading `IfIndex` union variant inside `IP_ADAPTER_ADDRESSES_LH`.
        let raw_if4 = unsafe { aa.Anonymous1.Anonymous.IfIndex };
        let if_index_v4 = (raw_if4 != 0).then_some(raw_if4);
        let if_index_v6 = (aa.Ipv6IfIndex != 0).then_some(aa.Ipv6IfIndex);
        let is_up = aa.OperStatus.0 == 1;

        adapters.push(NetworkAdapterInfo {
            id,
            name,
            description,
            kind,
            is_up,
            is_virtual: looks_virtual,
            if_index_v4,
            if_index_v6,
            ipv4_addrs: v4_list.into_iter().map(|ip| ip.to_string()).collect(),
            ipv6_addrs: v6_list.into_iter().map(|ip| ip.to_string()).collect(),
            gateways,
        });
    }

    adapters.sort_by(|a, b| {
        (
            !a.is_up,
            a.gateways.is_empty(),
            a.is_virtual,
            a.name.to_lowercase(),
        )
            .cmp(&(
                !b.is_up,
                b.gateways.is_empty(),
                b.is_virtual,
                b.name.to_lowercase(),
            ))
    });
    adapters
}

/// Looks up one active/configured network adapter by its GUID `adapter_id` (case-insensitive).
pub fn resolve_network_adapter(adapter_id: &str) -> Option<NetworkAdapterInfo> {
    let needle = adapter_id.trim();
    if needle.is_empty() {
        return None;
    }
    list_network_adapters()
        .into_iter()
        .find(|a| a.id.eq_ignore_ascii_case(needle))
}

unsafe fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.0.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.0.add(len) != 0 && len < 2048 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
        .trim()
        .to_string()
}

unsafe fn sockaddr_to_ip(
    sockaddr: *const windows::Win32::Networking::WinSock::SOCKADDR,
    len: i32,
) -> Option<IpAddr> {
    if sockaddr.is_null() || len < std::mem::size_of::<u16>() as i32 {
        return None;
    }
    let sa = &*sockaddr;
    if sa.sa_family == AF_INET && len >= std::mem::size_of::<SOCKADDR_IN>() as i32 {
        let sin = &*sockaddr.cast::<SOCKADDR_IN>();
        return Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
            sin.sin_addr.S_un.S_addr,
        ))));
    }
    if sa.sa_family == AF_INET6 && len >= std::mem::size_of::<SOCKADDR_IN6>() as i32 {
        let sin6 = &*sockaddr.cast::<SOCKADDR_IN6>();
        return Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_list_network_adapters_on_windows() {
        let adapters = list_network_adapters();
        for adapter in &adapters {
            assert!(!adapter.id.is_empty());
            assert!(!adapter.name.is_empty());
        }
    }

    #[test]
    fn can_snapshot_current_process_on_windows() {
        let own_pid = std::process::id();
        let snaps = snapshot_processes();
        assert!(!snaps.is_empty());
        let me = snaps.iter().find(|p| p.pid == own_pid).unwrap();
        assert!(me.creation_time > 0);
        assert!(!me.exe_path.is_empty());
    }

    #[test]
    fn can_extract_icon_and_check_elevation_on_windows() {
        let _ = is_elevated();
        let explorer = r"C:\Windows\explorer.exe";
        if std::path::Path::new(explorer).exists() {
            let icon = extract_exe_icon_data_url(explorer);
            assert!(icon
                .as_deref()
                .is_some_and(|s| s.starts_with("data:image/png;base64,")));
            let name = resolve_exe_display_name(explorer);
            assert!(!name.is_empty());
        }
    }
}
