//! Minimal, isolated dynamic FFI wrapper for official WinDivert 2.2.2 (`WinDivert.dll`).
//!
//! Loading `WinDivert.dll` dynamically at runtime satisfies LGPLv3 dynamic-linking requirements,
//! avoids native C build dependencies, and produces clear errors if the DLL or driver is missing.
//!
//! All struct layouts and constants are verified directly against WinDivert 2.2.2 `include/windivert.h`.

#[cfg(windows)]
mod imp {
    use std::ffi::{c_char, c_void, CString};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::Arc;

    use libloading::{Library, Symbol};
    use thiserror::Error;
    use windows::Win32::Foundation::GetLastError;

    pub type WinHandle = isize;
    pub const INVALID_HANDLE_VALUE: WinHandle = -1;

    pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
    pub const WINDIVERT_LAYER_SOCKET: u32 = 3;

    pub const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;

    pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
    pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;

    pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
    pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
    pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

    pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

    pub const WINDIVERT_MTU_MAX: usize = 40 + 0xFFFF;

    /// Windows error codes commonly returned by WinDivert calls.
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

    /// Exact ABI match for `WINDIVERT_ADDRESS` in WinDivert 2.2.2 `windivert.h`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct WinDivertAddress {
        pub timestamp: i64,
        /// Packed bitfields:
        /// - bits 0..8: Layer
        /// - bits 8..16: Event
        /// - bit 16: Sniffed
        /// - bit 17: Outbound
        /// - bit 18: Loopback
        /// - bit 19: Impostor
        /// - bit 20: IPv6
        /// - bit 21: IPChecksum
        /// - bit 22: TCPChecksum
        /// - bit 23: UDPChecksum
        pub bitfields: u32,
        pub reserved2: u32,
        pub data: WinDivertAddressData,
    }

    // Compile-time ABI layout verification against WinDivert 2.2.2 x64 `windivert.h`.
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

        #[cfg(test)]
        #[inline]
        pub fn is_outbound(&self) -> bool {
            (self.bitfields & (1 << 17)) != 0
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

        /// Returns the `SOCKET` layer metadata. Caller must only call on SOCKET-layer addresses.
        #[inline]
        pub fn socket(&self) -> WinDivertDataSocket {
            // SAFETY: Plain-old-data union view; valid when `self` came from `WINDIVERT_LAYER_SOCKET`.
            unsafe { self.data.socket }
        }
    }

    /// Converts WinDivert's host-byte-order `[u32; 4]` socket address into an `IpAddr`.
    /// Per WinDivert `windivert_helper.c`: IPv4 addresses are stored as IPv4-mapped IPv6
    /// with `addr[3] == 0 && addr[2] == 0 && addr[1] == 0x0000_FFFF` and `addr[0]` as host-order IPv4.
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
    type FnSend = unsafe extern "C" fn(
        WinHandle,
        *const c_void,
        u32,
        *mut u32,
        *const WinDivertAddress,
    ) -> i32;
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
    type FnCalcChecksums =
        unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

    /// Dynamically loaded `WinDivert.dll` symbol table.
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

    // SAFETY: WinDivert DLL functions are thread-safe per WinDivert documentation, and `_lib`
    // stays alive as long as `Arc<WinDivertLib>` exists.
    unsafe impl Send for WinDivertLib {}
    unsafe impl Sync for WinDivertLib {}

    impl WinDivertLib {
        /// Loads `WinDivert.dll`, searching next to the executable first, then common dev locations,
        /// then the default Windows DLL search path.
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
                    Err(WinDivertError::LoadLibrary { source, .. }) => {
                        last_err = Some(source);
                    }
                    Err(other) => return Err(other),
                }
            }

            // Final fallback: let OS loader resolve `WinDivert.dll`.
            match Self::load_from_path(Path::new("WinDivert.dll")) {
                Ok(lib) => Ok(lib),
                Err(WinDivertError::LoadLibrary { source, .. }) => {
                    Err(WinDivertError::LoadLibrary {
                        searched: searched.join(", "),
                        source: last_err.unwrap_or(source),
                    })
                }
                Err(other) => Err(other),
            }
        }

        pub fn load_from_path(path: &Path) -> Result<Arc<Self>, WinDivertError> {
            // SAFETY: Loading official `WinDivert.dll` from an explicit path. The resulting
            // `Library` is kept inside `WinDivertLib` for the lifetime of all resolved function pointers.
            let lib =
                unsafe { Library::new(path) }.map_err(|source| WinDivertError::LoadLibrary {
                    searched: path.display().to_string(),
                    source,
                })?;

            unsafe fn get_sym<T: Copy>(
                lib: &Library,
                name: &'static [u8],
                label: &'static str,
            ) -> Result<T, WinDivertError> {
                // SAFETY: Caller guarantees `T` matches the C signature in `windivert.h`.
                let sym: Symbol<'_, T> =
                    lib.get(name)
                        .map_err(|source| WinDivertError::MissingSymbol {
                            symbol: label,
                            source,
                        })?;
                Ok(*sym)
            }

            // SAFETY: Each symbol signature matches `windivert.h` (WinDivert 2.2.2).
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
            // SAFETY: `c_filter` is a valid NUL-terminated string.
            let raw = unsafe { (self.open)(c_filter.as_ptr(), layer, priority, flags) };
            if raw == INVALID_HANDLE_VALUE {
                let code = last_error();
                let hint = match code {
                    ERROR_ACCESS_DENIED => {
                        "Administrator privileges are required (or antivirus blocked WinDivert64.sys)"
                    }
                    2 => "WinDivert64.sys driver file not found next to WinDivert.dll",
                    ERROR_INVALID_PARAMETER => "Invalid WinDivert filter expression or parameters",
                    577 => "Driver signature verification failed (check HVCI / Secure Boot / official signed WinDivert64.sys)",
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
            let ok = unsafe {
                (self.calc_checksums)(packet.as_mut_ptr().cast(), len, addr as *mut _, 0)
            };
            ok != 0
        }
    }

    /// Thread-safe handle wrapper supporting lock-free emergency shutdown from the watchdog thread.
    pub struct WinDivertHandle {
        lib: Arc<WinDivertLib>,
        raw: AtomicIsize,
    }

    // SAFETY: WinDivert explicitly supports concurrent `RecvEx`/`SendEx`/`Shutdown` across threads.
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

        /// Receives a batch of network packets into `packet_buf` and `addrs`.
        /// Returns `(bytes_received, packet_count)`.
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

            // SAFETY: Both buffers remain valid for the duration of this synchronous call.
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
            let count = (addr_len as usize) / std::mem::size_of::<WinDivertAddress>();
            Ok((recv_len as usize, count))
        }

        /// Receives a batch of `SOCKET` layer events (no packet payload).
        /// Returns the number of populated entries in `addrs`.
        pub fn recv_socket_events(&self, addrs: &mut [WinDivertAddress]) -> Result<usize, u32> {
            let Some(h) = self.raw_handle() else {
                return Err(ERROR_NO_DATA);
            };
            let mut addr_len = u32::try_from(std::mem::size_of_val(addrs)).unwrap_or(u32::MAX);

            // SAFETY: On `WINDIVERT_LAYER_SOCKET`, WinDivert accepts `NULL` packet buffer and 0 length.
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

        /// Sends a single packet synchronously.
        pub fn send_one(&self, packet: &[u8], addr: &WinDivertAddress) -> Result<(), u32> {
            let Some(h) = self.raw_handle() else {
                return Err(ERROR_OPERATION_ABORTED);
            };
            let pkt_len = u32::try_from(packet.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
            // SAFETY: `packet` and `addr` are valid for the duration of the synchronous call.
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

        /// Sends a batch of packed packets synchronously.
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
            // SAFETY: `packets` and `addrs` are valid for the duration of the synchronous call.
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

        /// Immediately stops WinDivert capture/injection on this handle and unblocks waiting threads.
        /// Safe to call from any thread (including the watchdog thread) with no locks held.
        pub fn shutdown(&self) {
            if let Some(h) = self.raw_handle() {
                // SAFETY: `WinDivertShutdown` is thread-safe and idempotent.
                let _ = unsafe { (self.lib.shutdown)(h, WINDIVERT_SHUTDOWN_BOTH) };
            }
        }

        /// Shuts down and closes the handle (idempotent).
        pub fn close(&self) {
            let h = self.raw.swap(INVALID_HANDLE_VALUE, Ordering::AcqRel);
            if h != INVALID_HANDLE_VALUE {
                // SAFETY: `h` was swapped out atomically so it is closed exactly once.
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
        // SAFETY: `GetLastError` reads thread-local last error with no preconditions.
        unsafe { GetLastError().0 }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn socket_addr_ipv4_mapped_conversion() {
            // 93.184.216.34 = 0x5DB8D822 in host order
            let raw = [0x5DB8_D822, 0x0000_FFFF, 0, 0];
            assert_eq!(
                socket_addr_to_ip(raw),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
            );
        }

        #[test]
        fn bitfield_helpers_match_abi() {
            let mut addr = WinDivertAddress::default();
            addr.set_outbound(true);
            assert!(addr.is_outbound());
            assert_eq!(addr.bitfields, 1 << 17);
            addr.set_outbound(false);
            assert!(!addr.is_outbound());
            addr.set_checksum_flags(true, true, false);
            assert_eq!(addr.bitfields, (1 << 21) | (1 << 22));
        }
    }
}

#[cfg(windows)]
pub use imp::*;
