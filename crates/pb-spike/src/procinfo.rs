//! Minimal Windows process & TCP table helpers for Milestone M0.
//!
//! All `unsafe` Win32 calls are isolated in this module with safety comments.

#[cfg(windows)]
mod imp {
    use std::net::Ipv4Addr;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Resolves the full executable path for `pid` using `QueryFullProcessImageNameW`.
    /// Returns `None` for inaccessible/protected/exited processes.
    pub fn exe_path_for_pid(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }
        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` returns a valid
        // handle on success, which we unconditionally close via `CloseHandle` below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;

        let mut buf = vec![0u16; 512];
        let mut len = u32::try_from(buf.len()).unwrap_or(512);

        // SAFETY: `handle` is a valid process handle and `buf` has capacity `len` UTF-16 code units.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        };
        // SAFETY: `handle` was returned by `OpenProcess` and is not used after this call.
        let _ = unsafe { CloseHandle(handle) };

        if ok.is_err() || len == 0 {
            return None;
        }
        let slice = &buf[..usize::try_from(len).unwrap_or(0)];
        Some(String::from_utf16_lossy(slice))
    }

    /// Fallback PID lookup via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` for IPv4 TCP
    /// when a SYN's `SOCKET` `CONNECT` event was missed or delayed past the pending-SYN deadline.
    pub fn lookup_tcp_v4_pid(
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u32> {
        let mut size: u32 = 0;
        // First call queries the required buffer size.
        // SAFETY: Passing `None` buffer with `size = 0` is the documented Win32 sizing query.
        let ret = unsafe {
            GetExtendedTcpTable(
                None,
                &mut size,
                false,
                u32::from(AF_INET.0),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret != ERROR_INSUFFICIENT_BUFFER.0 && ret != NO_ERROR.0 {
            return None;
        }
        if size == 0 {
            return None;
        }

        // Add small slack in case new sockets appeared between sizing and fetch.
        let alloc_bytes = usize::try_from(size).ok()?.saturating_add(4096);
        let alloc_u32s = alloc_bytes.div_ceil(std::mem::size_of::<u32>());
        let mut buf = vec![0u32; alloc_u32s];
        let mut buf_size = u32::try_from(buf.len() * std::mem::size_of::<u32>()).ok()?;

        // SAFETY: `buf` is 4-byte aligned (matching `MIB_TCPTABLE_OWNER_PID`) and `buf_size`
        // matches its byte length.
        let ret = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut buf_size,
                false,
                u32::from(AF_INET.0),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret != NO_ERROR.0 {
            return None;
        }

        let header_size = std::mem::size_of::<u32>();
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        if usize::try_from(buf_size).unwrap_or(0) < header_size {
            return None;
        }

        // SAFETY: `buf` starts with `MIB_TCPTABLE_OWNER_PID` whose first field is `dwNumEntries`.
        let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let num_entries = usize::try_from(unsafe { (*table_ptr).dwNumEntries }).ok()?;
        let max_rows = (usize::try_from(buf_size).ok()?.saturating_sub(header_size)) / row_size;
        let count = num_entries.min(max_rows);

        // SAFETY: `table` contains at least `count` contiguous `MIB_TCPROW_OWNER_PID` entries
        // starting at `(*table_ptr).table[0]`.
        let rows =
            unsafe { std::slice::from_raw_parts(std::ptr::addr_of!((*table_ptr).table[0]), count) };

        let target_remote_be = u32::from_ne_bytes(remote_ip.octets());
        let mut local_port_fallback = None;

        for row in rows {
            // Win32 MIB_TCPROW stores ports in network byte order in the low 16 bits.
            let row_local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if row_local_port != local_port {
                continue;
            }
            let row_remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            if row.dwRemoteAddr == target_remote_be && row_remote_port == remote_port {
                return Some(row.dwOwningPid);
            }
            // Keep first matching local_port in case remote fields aren't populated yet.
            if local_port_fallback.is_none() {
                local_port_fallback = Some(row.dwOwningPid);
            }
        }
        local_port_fallback
    }
}

#[cfg(not(windows))]
mod imp {
    use std::net::Ipv4Addr;

    pub fn exe_path_for_pid(_pid: u32) -> Option<String> {
        None
    }

    pub fn lookup_tcp_v4_pid(
        _local_port: u16,
        _remote_ip: Ipv4Addr,
        _remote_port: u16,
    ) -> Option<u32> {
        None
    }
}

pub use imp::{exe_path_for_pid, lookup_tcp_v4_pid};

/// Normalizes a Windows path for case-insensitive comparison.
pub fn normalize_exe_path(path: &str) -> String {
    let trimmed = path.trim();
    let without_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    without_prefix.replace('/', "\\").to_ascii_lowercase()
}

/// Extracts the lowercased filename component (e.g. `curl-proxied.exe`).
pub fn exe_basename(path: &str) -> String {
    let norm = normalize_exe_path(path);
    norm.rsplit('\\').next().unwrap_or(&norm).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_works() {
        assert_eq!(
            normalize_exe_path(r"\\?\C:/Program Files/App/App.EXE"),
            r"c:\program files\app\app.exe"
        );
        assert_eq!(exe_basename(r"C:\Windows\System32\curl.exe"), "curl.exe");
    }
}
