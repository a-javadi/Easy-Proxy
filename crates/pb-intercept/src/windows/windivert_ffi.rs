//! Minimal, isolated dynamic FFI wrapper for official WinDivert 2.2.2 (`WinDivert.dll`).
//!
//! All struct layouts match WinDivert 2.2.2 `include/windivert.h` with compile-time ABI assertions.

use std::ffi::{c_char, c_void, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;

use ::windows::Win32::Foundation::GetLastError;
use libloading::{Library, Symbol};
use thiserror::Error;

pub type WinHandle = isize;
pub const INVALID_HANDLE_VALUE: WinHandle = -1;

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: u32 = 1;
pub const WINDIVERT_LAYER_SOCKET: u32 = 3;

pub const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;

pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;

pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

pub const WINDIVERT_MTU_MAX: usize = 40 + 0xFFFF;

pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_NO_DATA: u32 = 232;
pub const ERROR_OPERATION_ABORTED: u32 = 995;

#[derive(Debug, Error)]
pub enum WinDivertError {
    #[error("failed to load WinDivert.dll (searched: {searched}): {source}")]
    LoadLibrary {
        searched: String,
        #[source]
        source: libloading::Error,
    },
    #[error("WinDivert.dll is missing symbol `{symbol}`: {source}")]
    MissingSymbol {
        symbol: &'static str,
        #[source]
        source: libloading::Error,
    },
    #[error("invalid filter string (contains interior NUL)")]
    InvalidFilterNul,
    #[error("WinDivertOpen failed (Win32 error {code}): {hint}")]
    OpenFailed { code: u32, hint: &'static str },
    #[error("WinDivert `{op}` failed (Win32 error {code})")]
    ApiFailed { op: &'static str, code: u32 },
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertDataNetwork {
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertDataSocket {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union WinDivertAddressData {
    pub network: WinDivertDataNetwork,
    pub socket: WinDivertDataSocket,
    pub reserved3: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub bitfields: u32,
    pub reserved2: u32,
    pub data: WinDivertAddressData,
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);
const _: () = assert!(std::mem::align_of::<WinDivertAddress>() == 8);
const _: () = assert!(std::mem::size_of::<WinDivertAddressData>() == 64);

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfields: 0,
            reserved2: 0,
            data: WinDivertAddressData {
                reserved3: [0u8; 64],
            },
        }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn event(&self) -> u8 {
        ((self.bitfields >> 8) & 0xFF) as u8
    }

    #[inline]
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.bitfields |= 1 << 17;
        } else {
            self.bitfields &= !(1 << 17);
        }
    }

    #[inline]
    pub fn set_checksum_flags(&mut self, ip: bool, tcp: bool, udp: bool) {
        if ip {
            self.bitfields |= 1 << 21;
        } else {
            self.bitfields &= !(1 << 21);
        }
        if tcp {
            self.bitfields |= 1 << 22;
        } else {
            self.bitfields &= !(1 << 22);
        }
        if udp {
            self.bitfields |= 1 << 23;
        } else {
            self.bitfields &= !(1 << 23);
        }
    }

    #[inline]
    pub fn network(&self) -> WinDivertDataNetwork {
        // SAFETY: Valid plain-old-data union view on `WINDIVERT_LAYER_NETWORK` addresses.
        unsafe { self.data.network }
    }

    #[inline]
    pub fn set_network(&mut self, if_idx: u32, sub_if_idx: u32) {
        self.data.network = WinDivertDataNetwork { if_idx, sub_if_idx };
    }

    #[inline]
    pub fn socket(&self) -> WinDivertDataSocket {
        // SAFETY: Valid plain-old-data union view on `WINDIVERT_LAYER_SOCKET` addresses.
        unsafe { self.data.socket }
    }
}

pub fn socket_addr_to_ip(addr: [u32; 4]) -> IpAddr {
    if addr[3] == 0 && addr[2] == 0 && addr[1] == 0x0000_FFFF {
        IpAddr::V4(Ipv4Addr::from(addr[0]))
    } else {
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&addr[3].to_be_bytes());
        bytes[4..8].copy_from_slice(&addr[2].to_be_bytes());
        bytes[8..12].copy_from_slice(&addr[1].to_be_bytes());
        bytes[12..16].copy_from_slice(&addr[0].to_be_bytes());
        IpAddr::V6(Ipv6Addr::from(bytes))
    }
}

type FnOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> WinHandle;
type FnRecvEx = unsafe extern "C" fn(
    WinHandle,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut WinDivertAddress,
    *mut u32,
    *mut c_void,
) -> i32;
type FnSend =
    unsafe extern "C" fn(WinHandle, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnSendEx = unsafe extern "C" fn(
    WinHandle,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const WinDivertAddress,
    u32,
    *mut c_void,
) -> i32;
type FnShutdown = unsafe extern "C" fn(WinHandle, u32) -> i32;
type FnClose = unsafe extern "C" fn(WinHandle) -> i32;
type FnSetParam = unsafe extern "C" fn(WinHandle, u32, u64) -> i32;
type FnCalcChecksums = unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

pub struct WinDivertLib {
    _lib: Library,
    open: FnOpen,
    recv_ex: FnRecvEx,
    send: FnSend,
    send_ex: FnSendEx,
    shutdown: FnShutdown,
    close: FnClose,
    set_param: FnSetParam,
    calc_checksums: FnCalcChecksums,
}

// SAFETY: WinDivert DLL symbols are thread-safe and `_lib` outlives all function pointers.
unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

impl WinDivertLib {
    pub fn load_default() -> Result<Arc<Self>, WinDivertError> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("WinDivert.dll"));
            }
        }
        candidates.push(PathBuf::from(
            r"third_party\windivert\WinDivert-2.2.2-A\x64\WinDivert.dll",
        ));
        candidates.push(PathBuf::from("WinDivert.dll"));

        let mut last_err = None;
        let mut searched = Vec::new();
        for path in &candidates {
            searched.push(path.display().to_string());
            if path.as_os_str() != "WinDivert.dll" && !path.exists() {
                continue;
            }
            match Self::load_from_path(path) {
                Ok(lib) => return Ok(lib),
                Err(WinDivertError::LoadLibrary { source, .. }) => last_err = Some(source),
                Err(other) => return Err(other),
            }
        }

        match Self::load_from_path(Path::new("WinDivert.dll")) {
            Ok(lib) => Ok(lib),
            Err(WinDivertError::LoadLibrary { source, .. }) => Err(WinDivertError::LoadLibrary {
                searched: searched.join(", "),
                source: last_err.unwrap_or(source),
            }),
            Err(other) => Err(other),
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Arc<Self>, WinDivertError> {
        // SAFETY: Dynamically loading official signed `WinDivert.dll`.
        let lib = unsafe { Library::new(path) }.map_err(|source| WinDivertError::LoadLibrary {
            searched: path.display().to_string(),
            source,
        })?;

        unsafe fn get_sym<T: Copy>(
            lib: &Library,
            name: &'static [u8],
            label: &'static str,
        ) -> Result<T, WinDivertError> {
            // SAFETY: Caller guarantees `T` matches WinDivert 2.2.2 `windivert.h`.
            let sym: Symbol<'_, T> =
                lib.get(name)
                    .map_err(|source| WinDivertError::MissingSymbol {
                        symbol: label,
                        source,
                    })?;
            Ok(*sym)
        }

        // SAFETY: All symbols match WinDivert 2.2.2 `windivert.h`.
        let (open, recv_ex, send, send_ex, shutdown, close, set_param, calc_checksums) = unsafe {
            (
                get_sym::<FnOpen>(&lib, b"WinDivertOpen\0", "WinDivertOpen")?,
                get_sym::<FnRecvEx>(&lib, b"WinDivertRecvEx\0", "WinDivertRecvEx")?,
                get_sym::<FnSend>(&lib, b"WinDivertSend\0", "WinDivertSend")?,
                get_sym::<FnSendEx>(&lib, b"WinDivertSendEx\0", "WinDivertSendEx")?,
                get_sym::<FnShutdown>(&lib, b"WinDivertShutdown\0", "WinDivertShutdown")?,
                get_sym::<FnClose>(&lib, b"WinDivertClose\0", "WinDivertClose")?,
                get_sym::<FnSetParam>(&lib, b"WinDivertSetParam\0", "WinDivertSetParam")?,
                get_sym::<FnCalcChecksums>(
                    &lib,
                    b"WinDivertHelperCalcChecksums\0",
                    "WinDivertHelperCalcChecksums",
                )?,
            )
        };

        Ok(Arc::new(Self {
            _lib: lib,
            open,
            recv_ex,
            send,
            send_ex,
            shutdown,
            close,
            set_param,
            calc_checksums,
        }))
    }

    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> Result<WinDivertHandle, WinDivertError> {
        let c_filter = CString::new(filter).map_err(|_| WinDivertError::InvalidFilterNul)?;
        // SAFETY: `c_filter` is NUL-terminated.
        let raw = unsafe { (self.open)(c_filter.as_ptr(), layer, priority, flags) };
        if raw == INVALID_HANDLE_VALUE {
            let code = last_error();
            let hint = match code {
                ERROR_ACCESS_DENIED => {
                    "Administrator privileges are required (or antivirus blocked WinDivert64.sys)"
                }
                2 => "WinDivert64.sys driver file not found next to WinDivert.dll",
                ERROR_INVALID_PARAMETER => "Invalid WinDivert filter expression or parameters",
                577 => "Driver signature verification failed (check HVCI / official signed WinDivert64.sys)",
                1275 => "Driver blocked by Windows / security policy",
                _ => "Check WinDivert64.sys presence, admin elevation, and antivirus logs",
            };
            return Err(WinDivertError::OpenFailed { code, hint });
        }
        Ok(WinDivertHandle {
            lib: Arc::clone(self),
            raw: AtomicIsize::new(raw),
        })
    }

    pub fn calc_checksums(&self, packet: &mut [u8], addr: &mut WinDivertAddress) -> bool {
        let Ok(len) = u32::try_from(packet.len()) else {
            return false;
        };
        // SAFETY: `packet` is valid for `len` bytes and `addr` is a valid mutable pointer.
        unsafe { (self.calc_checksums)(packet.as_mut_ptr().cast(), len, addr as *mut _, 0) != 0 }
    }
}

pub struct WinDivertHandle {
    lib: Arc<WinDivertLib>,
    raw: AtomicIsize,
}

// SAFETY: WinDivert supports concurrent RecvEx/SendEx/Shutdown across threads.
unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    #[inline]
    fn raw_handle(&self) -> Option<WinHandle> {
        let h = self.raw.load(Ordering::Acquire);
        if h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(h)
        }
    }

    pub fn set_param(&self, param: u32, value: u64) -> Result<(), WinDivertError> {
        let Some(h) = self.raw_handle() else {
            return Err(WinDivertError::ApiFailed {
                op: "WinDivertSetParam",
                code: ERROR_OPERATION_ABORTED,
            });
        };
        // SAFETY: `h` is an open WinDivert handle.
        let ok = unsafe { (self.lib.set_param)(h, param, value) };
        if ok == 0 {
            return Err(WinDivertError::ApiFailed {
                op: "WinDivertSetParam",
                code: last_error(),
            });
        }
        Ok(())
    }

    pub fn recv_batch(
        &self,
        packet_buf: &mut [u8],
        addrs: &mut [WinDivertAddress],
    ) -> Result<(usize, usize), u32> {
        let Some(h) = self.raw_handle() else {
            return Err(ERROR_NO_DATA);
        };
        let mut recv_len: u32 = 0;
        let mut addr_len = u32::try_from(std::mem::size_of_val(addrs)).unwrap_or(u32::MAX);
        let pkt_len = u32::try_from(packet_buf.len()).unwrap_or(u32::MAX);

        // SAFETY: Both buffers stay alive for the synchronous call.
        let ok = unsafe {
            (self.lib.recv_ex)(
                h,
                packet_buf.as_mut_ptr().cast(),
                pkt_len,
                &mut recv_len,
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok((
            recv_len as usize,
            (addr_len as usize) / std::mem::size_of::<WinDivertAddress>(),
        ))
    }

    pub fn recv_socket_events(&self, addrs: &mut [WinDivertAddress]) -> Result<usize, u32> {
        let Some(h) = self.raw_handle() else {
            return Err(ERROR_NO_DATA);
        };
        let mut addr_len = u32::try_from(std::mem::size_of_val(addrs)).unwrap_or(u32::MAX);

        // SAFETY: On SOCKET layer, WinDivert accepts NULL packet buffer and 0 length.
        let ok = unsafe {
            (self.lib.recv_ex)(
                h,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok((addr_len as usize) / std::mem::size_of::<WinDivertAddress>())
    }

    pub fn send_one(&self, packet: &[u8], addr: &WinDivertAddress) -> Result<(), u32> {
        let Some(h) = self.raw_handle() else {
            return Err(ERROR_OPERATION_ABORTED);
        };
        let pkt_len = u32::try_from(packet.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        // SAFETY: `packet` and `addr` are valid for the synchronous call.
        let ok = unsafe {
            (self.lib.send)(
                h,
                packet.as_ptr().cast(),
                pkt_len,
                std::ptr::null_mut(),
                addr,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    pub fn send_batch(&self, packets: &[u8], addrs: &[WinDivertAddress]) -> Result<(), u32> {
        if addrs.is_empty() {
            return Ok(());
        }
        let Some(h) = self.raw_handle() else {
            return Err(ERROR_OPERATION_ABORTED);
        };
        let pkt_len = u32::try_from(packets.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        let addr_len =
            u32::try_from(std::mem::size_of_val(addrs)).map_err(|_| ERROR_INVALID_PARAMETER)?;
        // SAFETY: `packets` and `addrs` are valid for the synchronous call.
        let ok = unsafe {
            (self.lib.send_ex)(
                h,
                packets.as_ptr().cast(),
                pkt_len,
                std::ptr::null_mut(),
                0,
                addrs.as_ptr(),
                addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(h) = self.raw_handle() {
            // SAFETY: Thread-safe and idempotent.
            let _ = unsafe { (self.lib.shutdown)(h, WINDIVERT_SHUTDOWN_BOTH) };
        }
    }

    pub fn close(&self) {
        let h = self.raw.swap(INVALID_HANDLE_VALUE, Ordering::AcqRel);
        if h != INVALID_HANDLE_VALUE {
            // SAFETY: Atomically swapped out so closed exactly once.
            let _ = unsafe { (self.lib.shutdown)(h, WINDIVERT_SHUTDOWN_BOTH) };
            let _ = unsafe { (self.lib.close)(h) };
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        self.close();
    }
}

fn last_error() -> u32 {
    // SAFETY: Reads thread-local Win32 error code.
    unsafe { GetLastError().0 }
}
