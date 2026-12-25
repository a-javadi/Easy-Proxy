//! Windows Named Pipe server and async RPC client with strict SDDL DACLs (Section 13.2).
//!
//! Security model:
//! - `reject_remote_clients(true)` on every pipe instance (blocks all SMB/network clients).
//! - `first_pipe_instance(true)` on the initial instance (prevents pipe-squatting).
//! - Explicit protected DACL via `ConvertStringSecurityDescriptorToSecurityDescriptorW`:
//!   * With `allowed_sid`: `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<SID>)`
//!   * Without `allowed_sid`: `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)`
//! - Strict SID grammar validation before interpolating into SDDL.

use thiserror::Error;

/// Default Named Pipe path for the Easy-Proxy Windows service.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\EasyProxyService";

/// Errors returned by Named Pipe validation, DACL construction, server, or client operations.
#[derive(Debug, Error)]
pub enum PipeError {
    #[error("invalid Windows SID `{sid}`: {reason}")]
    InvalidSid { sid: String, reason: String },
    #[error("failed to query current Windows user SID: {0}")]
    CurrentUserSid(String),
    #[error("failed to build Windows pipe security descriptor: {0}")]
    SecurityDescriptor(String),
    #[error("pipe I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates a Windows string SID (`S-1-<auth>-<subauth>...`) strictly to prevent SDDL injection.
pub fn validate_sid_str(sid: &str) -> Result<&str, PipeError> {
    if sid.is_empty() || sid.len() > 256 {
        return Err(PipeError::InvalidSid {
            sid: sid.to_string(),
            reason: "SID must be between 1 and 256 bytes".into(),
        });
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(PipeError::InvalidSid {
            sid: sid.to_string(),
            reason: "SID must start with 'S-1-'".into(),
        });
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 2 || parts.len() > 17 {
        return Err(PipeError::InvalidSid {
            sid: sid.to_string(),
            reason: "SID must include identifier authority and 1..=16 subauthorities".into(),
        });
    }

    let authority = parts[0];
    if authority.is_empty()
        || !authority.bytes().all(|b| b.is_ascii_digit())
        || authority.parse::<u64>().is_err()
    {
        return Err(PipeError::InvalidSid {
            sid: sid.to_string(),
            reason: "invalid SID identifier authority".into(),
        });
    }

    for sub in &parts[1..] {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) || sub.parse::<u32>().is_err()
        {
            return Err(PipeError::InvalidSid {
                sid: sid.to_string(),
                reason: "invalid SID subauthority".into(),
            });
        }
    }

    Ok(sid)
}

/// Builds the protected SDDL DACL string for the Named Pipe.
pub fn build_pipe_sddl(allowed_sid: Option<&str>) -> Result<String, PipeError> {
    match allowed_sid {
        Some(raw_sid) => {
            let sid = validate_sid_str(raw_sid)?;
            Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"))
        }
        None => Ok("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)".to_string()),
    }
}

#[cfg(windows)]
mod win {
    use std::collections::HashMap;
    use std::ffi::{c_void, OsStr};
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use dashmap::DashMap;
    use pb_core::{
        AppChildGroup, Config, DnsHealth, EngineStatus, Event, HotspotConfig, HotspotStatus, Proxy,
        ProxyHealth,
    };
    use thiserror::Error;
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
    };
    use tokio::sync::{broadcast, mpsc, oneshot, watch, Notify, Semaphore};
    use tokio::task::{JoinHandle, JoinSet};
    use tracing::{debug, info, warn};
    use uuid::Uuid;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, FALSE, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{build_pipe_sddl, validate_sid_str, PipeError, DEFAULT_PIPE_NAME};
    use crate::protocol::{
        encode_frame, read_bounded_frame, FrameReadError, ProtocolError, RpcError, RpcFrame,
        RpcMethod, RpcRequest, RpcResponse, RpcValue, PROTOCOL_VERSION,
    };
    use crate::runtime::ServiceRuntime;

    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_IN_FLIGHT_RPCS: usize = 32;
    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: `self.0` is an owned Win32 handle opened by `OpenProcessToken`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
                // or `ConvertSidToStringSidW` on the process local heap and has not been freed yet.
                let _ = unsafe { LocalFree(HLOCAL(self.0)) };
            }
        }
    }

    /// Queries the current process token user SID as an `S-1-...` string.
    pub fn current_user_sid_string() -> Result<String, PipeError> {
        let mut token = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for the current process;
        // `token` is wrapped in `HandleGuard` and closed unconditionally on drop.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|e| PipeError::CurrentUserSid(format!("OpenProcessToken failed: {e}")))?;
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: First `GetTokenInformation` query with `None` buffer retrieves required size.
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            return Err(PipeError::CurrentUserSid(
                "GetTokenInformation(TokenUser) returned size 0".into(),
            ));
        }

        // Allocate in `u64` units so buffer satisfies `TOKEN_USER` alignment on 64-bit Windows.
        let word_len = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; word_len];
        // SAFETY: `token` is valid and `buf` has at least `needed` bytes with 8-byte alignment.
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| PipeError::CurrentUserSid(format!("GetTokenInformation failed: {e}")))?;

        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(PipeError::CurrentUserSid(
                "GetTokenInformation returned truncated TOKEN_USER".into(),
            ));
        }
        // SAFETY: `buf` was populated with a valid `TOKEN_USER` structure by `GetTokenInformation`.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `sid` points inside `buf`, which outlives `ConvertSidToStringSidW`.
        unsafe { ConvertSidToStringSidW(sid, &mut sid_pwstr) }.map_err(|e| {
            PipeError::CurrentUserSid(format!("ConvertSidToStringSidW failed: {e}"))
        })?;
        let _sid_guard = LocalMemGuard(sid_pwstr.0.cast());

        // SAFETY: `ConvertSidToStringSidW` succeeded and wrote a NUL-terminated UTF-16 string.
        let sid_str = unsafe { sid_pwstr.to_string() }
            .map_err(|e| PipeError::CurrentUserSid(format!("invalid UTF-16 in user SID: {e}")))?;
        validate_sid_str(&sid_str)?;
        Ok(sid_str)
    }

    fn create_pipe_instance(
        pipe_name: &str,
        allowed_sid: Option<&str>,
        first_instance: bool,
    ) -> Result<NamedPipeServer, PipeError> {
        let sddl = build_pipe_sddl(allowed_sid)?;
        let wide_sddl: Vec<u16> = OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut p_sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide_sddl` is a NUL-terminated UTF-16 string; `p_sd` is freed by `_sd_guard`
        // via `LocalFree` after `create_with_security_attributes_raw` consumes `sa`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide_sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut p_sd,
                None,
            )
        }
        .map_err(|e| PipeError::SecurityDescriptor(format!("SDDL `{sddl}` failed: {e}")))?;
        let _sd_guard = LocalMemGuard(p_sd.0);

        let sa_len = u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).map_err(|_| {
            PipeError::SecurityDescriptor("SECURITY_ATTRIBUTES size overflow".into())
        })?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: sa_len,
            lpSecurityDescriptor: p_sd.0,
            bInheritHandle: FALSE,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .pipe_mode(PipeMode::Byte)
            .in_buffer_size(PIPE_BUFFER_BYTES)
            .out_buffer_size(PIPE_BUFFER_BYTES);

        // SAFETY: `sa` and `p_sd.0` remain valid for the synchronous `CreateNamedPipeW` call inside
        // `create_with_security_attributes_raw`, and `_sd_guard` frees `p_sd.0` immediately after.
        let server =
            unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast()) }?;
        Ok(server)
    }

    /// Configuration for [`PipeServer`].
    #[derive(Debug, Clone)]
    pub struct PipeServerConfig {
        pub pipe_name: String,
        pub allowed_sid: Option<String>,
        pub exit_on_disconnect: bool,
        pub disconnect_grace: Duration,
    }

    impl Default for PipeServerConfig {
        fn default() -> Self {
            Self {
                pipe_name: DEFAULT_PIPE_NAME.to_string(),
                allowed_sid: None,
                exit_on_disconnect: false,
                disconnect_grace: Duration::from_secs(2),
            }
        }
    }

    /// DACL-secured Named Pipe server hosting [`ServiceRuntime`].
    pub struct PipeServer {
        runtime: Arc<ServiceRuntime>,
        config: PipeServerConfig,
        initial_instance: NamedPipeServer,
    }

    impl PipeServer {
        /// Binds the initial `first_pipe_instance(true)` Named Pipe immediately so clients can
        /// connect as soon as `bind` returns.
        pub fn bind(
            runtime: Arc<ServiceRuntime>,
            config: PipeServerConfig,
        ) -> Result<Self, PipeError> {
            if let Some(ref sid) = config.allowed_sid {
                validate_sid_str(sid)?;
            }
            let initial_instance =
                create_pipe_instance(&config.pipe_name, config.allowed_sid.as_deref(), true)?;
            info!(
                pipe = %config.pipe_name,
                has_allowed_sid = config.allowed_sid.is_some(),
                exit_on_disconnect = config.exit_on_disconnect,
                "Named Pipe server bound"
            );
            Ok(Self {
                runtime,
                config,
                initial_instance,
            })
        }

        /// Runs the accept loop until shutdown or `--exit-on-disconnect` grace expiry.
        pub async fn serve(
            self,
            mut external_shutdown: watch::Receiver<bool>,
        ) -> Result<(), PipeError> {
            self.runtime.ensure_event_forwarder();
            let mut runtime_shutdown = self.runtime.subscribe_shutdown();

            let active_clients = Arc::new(AtomicUsize::new(0));
            let disconnect_notify = Arc::new(Notify::new());
            let mut client_tasks: JoinSet<()> = JoinSet::new();
            let mut had_client = false;
            let mut grace_deadline: Option<tokio::time::Instant> = None;

            let mut server = Some(self.initial_instance);

            loop {
                if *external_shutdown.borrow() || *runtime_shutdown.borrow() {
                    break;
                }
                if self.config.exit_on_disconnect
                    && had_client
                    && active_clients.load(Ordering::SeqCst) == 0
                    && grace_deadline.is_none()
                {
                    grace_deadline =
                        Some(tokio::time::Instant::now() + self.config.disconnect_grace);
                }

                let current = server.as_ref();
                tokio::select! {
                    _ = external_shutdown.changed() => {
                        if *external_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = runtime_shutdown.changed() => {
                        if *runtime_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = disconnect_notify.notified() => {
                        if self.config.exit_on_disconnect
                            && had_client
                            && active_clients.load(Ordering::SeqCst) == 0
                            && grace_deadline.is_none()
                        {
                            grace_deadline = Some(tokio::time::Instant::now() + self.config.disconnect_grace);
                        }
                    }
                    _ = async {
                        match grace_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        if active_clients.load(Ordering::SeqCst) == 0 {
                            info!("all pipe clients disconnected; shutting down helper");
                            let _ = self.runtime.shutdown().await;
                            break;
                        }
                        grace_deadline = None;
                    }
                    Some(_) = client_tasks.join_next(), if !client_tasks.is_empty() => {}
                    connect_res = async {
                        match current {
                            Some(inst) => inst.connect().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match connect_res {
                            Ok(()) => {
                                let connected = server.take();
                                had_client = true;
                                grace_deadline = None;

                                match create_pipe_instance(
                                    &self.config.pipe_name,
                                    self.config.allowed_sid.as_deref(),
                                    false,
                                ) {
                                    Ok(next_inst) => {
                                        server = Some(next_inst);
                                    }
                                    Err(err) => {
                                        warn!(error = %err, "failed to create next pipe instance");
                                    }
                                }

                                if let Some(pipe) = connected {
                                    active_clients.fetch_add(1, Ordering::SeqCst);
                                    let rt = Arc::clone(&self.runtime);
                                    let active = Arc::clone(&active_clients);
                                    let notify = Arc::clone(&disconnect_notify);
                                    client_tasks.spawn(async move {
                                        handle_pipe_client(pipe, rt).await;
                                        if active.fetch_sub(1, Ordering::SeqCst) == 1 {
                                            notify.notify_one();
                                        }
                                    });
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "pipe connect() failed");
                                server = None;
                                if let Ok(next_inst) = create_pipe_instance(
                                    &self.config.pipe_name,
                                    self.config.allowed_sid.as_deref(),
                                    false,
                                ) {
                                    server = Some(next_inst);
                                } else {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
            }

            // Stop listening for new connections, then briefly drain active client responses
            // (notably the `Shutdown -> Ok` reply) before tearing down.
            drop(server);
            let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !client_tasks.is_empty() {
                tokio::select! {
                    _ = tokio::time::sleep_until(drain_deadline) => {
                        client_tasks.abort_all();
                        break;
                    }
                    res = client_tasks.join_next() => {
                        if res.is_none() {
                            break;
                        }
                    }
                }
            }

            let _ = self.runtime.stop_engine().await;
            Ok(())
        }
    }

    struct OutgoingFrame {
        frame: RpcFrame,
        close_after_send: bool,
    }

    async fn handle_pipe_client(pipe: NamedPipeServer, runtime: Arc<ServiceRuntime>) {
        debug!("pipe client connected");
        let (read_half, mut write_half) = tokio::io::split(pipe);
        let mut reader = BufReader::new(read_half);
        let (resp_tx, mut resp_rx) = mpsc::channel::<OutgoingFrame>(64);
        let mut event_rx = runtime.subscribe();
        let (close_tx, mut close_rx) = watch::channel(false);

        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    maybe_out = resp_rx.recv() => {
                        let Some(out) = maybe_out else { break; };
                        match encode_frame(&out.frame) {
                            Ok(bytes) => {
                                if write_half.write_all(&bytes).await.is_err() {
                                    break;
                                }
                                if out.close_after_send {
                                    let _ = write_half.flush().await;
                                    let _ = close_tx.send(true);
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "failed to encode RPC response frame");
                            }
                        }
                    }
                    ev_res = event_rx.recv() => {
                        match ev_res {
                            Ok(ev) => {
                                let frame = RpcFrame::Event(ev);
                                match encode_frame(&frame) {
                                    Ok(bytes) => {
                                        if write_half.write_all(&bytes).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        warn!(error = %err, "failed to encode event frame");
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(skipped, "pipe client event stream lagged; dropped events");
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RPCS));
        let mut rpc_tasks: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                _ = close_rx.changed() => {
                    if *close_rx.borrow() {
                        break;
                    }
                }
                Some(_) = rpc_tasks.join_next(), if !rpc_tasks.is_empty() => {}
                frame_res = read_bounded_frame(&mut reader) => {
                    match frame_res {
                        Ok(None) => break,
                        Ok(Some(RpcFrame::Request(req))) => {
                            let Ok(permit) = Arc::clone(&in_flight).acquire_owned().await else {
                                break;
                            };
                            let rt = Arc::clone(&runtime);
                            let tx = resp_tx.clone();
                            let is_shutdown = matches!(req.method, RpcMethod::Shutdown);
                            rpc_tasks.spawn(async move {
                                let _permit = permit;
                                if is_shutdown {
                                    // Stop engine & clear credentials first, send `Ok` response,
                                    // and then raise the service shutdown signal so the response
                                    // flushes cleanly to the caller before the pipe closes.
                                    let result = match rt.stop_engine().await {
                                        Ok(()) => {
                                            rt.credentials().clear();
                                            Ok(RpcValue::Ok)
                                        }
                                        Err(e) => Err(e),
                                    };
                                    let _ = tx
                                        .send(OutgoingFrame {
                                            frame: RpcFrame::Response(RpcResponse {
                                                id: req.id,
                                                result,
                                            }),
                                            close_after_send: true,
                                        })
                                        .await;
                                    rt.request_shutdown_signal();
                                } else {
                                    let result = rt.handle_method(req.method).await;
                                    let _ = tx
                                        .send(OutgoingFrame {
                                            frame: RpcFrame::Response(RpcResponse {
                                                id: req.id,
                                                result,
                                            }),
                                            close_after_send: false,
                                        })
                                        .await;
                                }
                            });
                        }
                        Ok(Some(_)) => {
                            let _ = resp_tx
                                .send(OutgoingFrame {
                                    frame: RpcFrame::Response(RpcResponse {
                                        id: 0,
                                        result: Err(RpcError::new(
                                            "UNEXPECTED_FRAME",
                                            "expected RPC request frame",
                                        )),
                                    }),
                                    close_after_send: false,
                                })
                                .await;
                        }
                        Err(FrameReadError::Protocol(ProtocolError::FrameTooLarge { .. }))
                        | Err(FrameReadError::Io(_)) => {
                            break;
                        }
                        Err(FrameReadError::Protocol(err)) => {
                            if resp_tx
                                .send(OutgoingFrame {
                                    frame: RpcFrame::Response(RpcResponse {
                                        id: 0,
                                        result: Err(RpcError::new("INVALID_FRAME", err.to_string())),
                                    }),
                                    close_after_send: false,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Wait briefly for in-flight tasks/writer flush, then clean up.
        drop(resp_tx);
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while rpc_tasks.join_next().await.is_some() {}
        })
        .await;
        rpc_tasks.abort_all();
        let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
        debug!("pipe client disconnected");
    }

    /// Errors returned by [`PipeClient`].
    #[derive(Debug, Error)]
    pub enum ClientError {
        #[error("timed out connecting to pipe `{pipe}` after {timeout:?}")]
        ConnectTimeout { pipe: String, timeout: Duration },
        #[error("pipe connection error: {0}")]
        Io(#[from] std::io::Error),
        #[error("RPC protocol error: {0}")]
        Protocol(#[from] ProtocolError),
        #[error("RPC error ({0})")]
        Rpc(#[from] RpcError),
        #[error("RPC call `{op}` timed out after {timeout:?}")]
        Timeout { op: &'static str, timeout: Duration },
        #[error("pipe client disconnected")]
        Disconnected,
        #[error("unexpected RPC response type for `{op}`")]
        UnexpectedResponse { op: &'static str },
    }

    struct ClientInner {
        next_id: AtomicU64,
        connected: AtomicBool,
        pending: DashMap<u64, oneshot::Sender<Result<RpcValue, RpcError>>>,
        out_tx: mpsc::Sender<Vec<u8>>,
        events_tx: broadcast::Sender<Event>,
        reader_task: JoinHandle<()>,
        writer_task: JoinHandle<()>,
    }

    impl Drop for ClientInner {
        fn drop(&mut self) {
            self.connected.store(false, Ordering::Release);
            self.reader_task.abort();
            self.writer_task.abort();
        }
    }

    struct PendingCleanup<'a> {
        pending: &'a DashMap<u64, oneshot::Sender<Result<RpcValue, RpcError>>>,
        id: u64,
        armed: bool,
    }

    impl Drop for PendingCleanup<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.pending.remove(&self.id);
            }
        }
    }

    /// Async Named Pipe RPC client with concurrent request multiplexing and live [`Event`] stream.
    #[derive(Clone)]
    pub struct PipeClient {
        inner: Arc<ClientInner>,
    }

    impl PipeClient {
        /// Connects to the default Easy-Proxy service pipe with [`DEFAULT_CONNECT_TIMEOUT`].
        pub async fn connect_default() -> Result<Self, ClientError> {
            Self::connect(DEFAULT_PIPE_NAME, DEFAULT_CONNECT_TIMEOUT).await
        }

        /// Connects to `pipe_name`, retrying `ERROR_PIPE_BUSY` and initial `ERROR_FILE_NOT_FOUND`
        /// within `connect_timeout`, while failing immediately on access denied or other errors.
        pub async fn connect(
            pipe_name: &str,
            connect_timeout: Duration,
        ) -> Result<Self, ClientError> {
            let pipe = open_pipe_with_timeout(pipe_name, connect_timeout).await?;
            Ok(Self::from_connected_pipe(pipe))
        }

        fn from_connected_pipe(pipe: NamedPipeClient) -> Self {
            let (read_half, mut write_half) = tokio::io::split(pipe);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
            let (events_tx, _) = broadcast::channel::<Event>(2048);

            let inner = Arc::new_cyclic(|weak: &std::sync::Weak<ClientInner>| {
                let weak_writer = weak.clone();
                let writer_task = tokio::spawn(async move {
                    while let Some(bytes) = out_rx.recv().await {
                        if write_half.write_all(&bytes).await.is_err() {
                            break;
                        }
                        // Drain already-queued frames before flushing for low-latency batching.
                        while let Ok(more) = out_rx.try_recv() {
                            if write_half.write_all(&more).await.is_err() {
                                return;
                            }
                        }
                        if write_half.flush().await.is_err() {
                            break;
                        }
                    }
                    if let Some(strong) = weak_writer.upgrade() {
                        strong.connected.store(false, Ordering::Release);
                    }
                });

                let weak_reader = weak.clone();
                let ev_tx = events_tx.clone();
                let reader_task = tokio::spawn(async move {
                    let mut reader = BufReader::new(read_half);
                    loop {
                        match read_bounded_frame(&mut reader).await {
                            Ok(Some(RpcFrame::Response(resp))) => {
                                if let Some(strong) = weak_reader.upgrade() {
                                    if let Some((_, tx)) = strong.pending.remove(&resp.id) {
                                        let _ = tx.send(resp.result);
                                    }
                                } else {
                                    break;
                                }
                            }
                            Ok(Some(RpcFrame::Event(ev))) => {
                                let _ = ev_tx.send(ev);
                            }
                            Ok(Some(RpcFrame::Request(_))) => {
                                warn!("pipe client received unexpected Request frame");
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }

                    if let Some(strong) = weak_reader.upgrade() {
                        strong.connected.store(false, Ordering::Release);
                        let ids: Vec<u64> = strong.pending.iter().map(|e| *e.key()).collect();
                        for id in ids {
                            if let Some((_, tx)) = strong.pending.remove(&id) {
                                let _ = tx.send(Err(RpcError::new(
                                    "PIPE_DISCONNECTED",
                                    "service pipe disconnected before response arrived",
                                )));
                            }
                        }
                    }
                });

                ClientInner {
                    next_id: AtomicU64::new(1),
                    connected: AtomicBool::new(true),
                    pending: DashMap::new(),
                    out_tx,
                    events_tx,
                    reader_task,
                    writer_task,
                }
            });

            Self { inner }
        }

        pub fn is_connected(&self) -> bool {
            self.inner.connected.load(Ordering::Acquire)
        }

        /// Subscribes to live [`Event`] notifications pushed from the service.
        pub fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.inner.events_tx.subscribe()
        }

        /// Sends an [`RpcMethod`] request and awaits its response up to [`DEFAULT_CALL_TIMEOUT`].
        pub async fn call(&self, method: RpcMethod) -> Result<RpcValue, ClientError> {
            self.call_with_timeout(method, DEFAULT_CALL_TIMEOUT).await
        }

        /// Sends an [`RpcMethod`] request and awaits its response up to `timeout`.
        pub async fn call_with_timeout(
            &self,
            method: RpcMethod,
            timeout: Duration,
        ) -> Result<RpcValue, ClientError> {
            if !self.is_connected() {
                return Err(ClientError::Disconnected);
            }
            let op = method_name(&method);
            let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
            let frame = RpcFrame::Request(RpcRequest { id, method });
            let bytes = encode_frame(&frame)?;

            let (tx, rx) = oneshot::channel();
            self.inner.pending.insert(id, tx);
            let mut cleanup = PendingCleanup {
                pending: &self.inner.pending,
                id,
                armed: true,
            };

            if self.inner.out_tx.send(bytes).await.is_err() {
                return Err(ClientError::Disconnected);
            }

            let resp = tokio::time::timeout(timeout, rx)
                .await
                .map_err(|_| ClientError::Timeout { op, timeout })?
                .map_err(|_| ClientError::Disconnected)?;

            cleanup.armed = false;
            resp.map_err(ClientError::Rpc)
        }

        pub async fn hello(&self) -> Result<crate::protocol::ServiceInfo, ClientError> {
            match self
                .call(RpcMethod::Hello {
                    client_version: PROTOCOL_VERSION,
                })
                .await?
            {
                RpcValue::Hello(info) => Ok(info),
                _ => Err(ClientError::UnexpectedResponse { op: "hello" }),
            }
        }

        pub async fn apply_config(
            &self,
            config: Config,
            credentials: HashMap<String, String>,
        ) -> Result<EngineStatus, ClientError> {
            match self
                .call(RpcMethod::ApplyConfig {
                    config,
                    credentials,
                })
                .await?
            {
                RpcValue::Status(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse { op: "apply_config" }),
            }
        }

        pub async fn start_engine(
            &self,
            config: Config,
            credentials: HashMap<String, String>,
        ) -> Result<EngineStatus, ClientError> {
            match self
                .call(RpcMethod::StartEngine {
                    config,
                    credentials,
                })
                .await?
            {
                RpcValue::Status(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse { op: "start_engine" }),
            }
        }

        pub async fn stop_engine(&self) -> Result<EngineStatus, ClientError> {
            match self.call(RpcMethod::StopEngine).await? {
                RpcValue::Status(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse { op: "stop_engine" }),
            }
        }

        pub async fn get_status(&self) -> Result<EngineStatus, ClientError> {
            match self.call(RpcMethod::GetStatus).await? {
                RpcValue::Status(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse { op: "get_status" }),
            }
        }

        pub async fn test_proxy(
            &self,
            config: Config,
            credentials: HashMap<String, String>,
            id: Uuid,
        ) -> Result<ProxyHealth, ClientError> {
            match self
                .call(RpcMethod::TestProxy {
                    config,
                    credentials,
                    id,
                })
                .await?
            {
                RpcValue::ProxyHealth(h) => Ok(h),
                _ => Err(ClientError::UnexpectedResponse { op: "test_proxy" }),
            }
        }

        pub async fn test_dns_server(
            &self,
            config: Config,
            credentials: HashMap<String, String>,
            id: Uuid,
        ) -> Result<DnsHealth, ClientError> {
            match self
                .call(RpcMethod::TestDnsServer {
                    config,
                    credentials,
                    id,
                })
                .await?
            {
                RpcValue::DnsHealth(h) => Ok(h),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "test_dns_server",
                }),
            }
        }

        pub async fn get_hotspot_status(&self) -> Result<HotspotStatus, ClientError> {
            match self.call(RpcMethod::GetHotspotStatus).await? {
                RpcValue::HotspotStatus(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "get_hotspot_status",
                }),
            }
        }

        pub async fn start_hotspot(
            &self,
            config: HotspotConfig,
            passphrase: Option<String>,
        ) -> Result<HotspotStatus, ClientError> {
            match self
                .call_with_timeout(
                    RpcMethod::StartHotspot {
                        config: Box::new(config),
                        passphrase,
                    },
                    Duration::from_secs(45),
                )
                .await?
            {
                RpcValue::HotspotStatus(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "start_hotspot",
                }),
            }
        }

        pub async fn stop_hotspot(&self) -> Result<HotspotStatus, ClientError> {
            match self
                .call_with_timeout(RpcMethod::StopHotspot, Duration::from_secs(30))
                .await?
            {
                RpcValue::HotspotStatus(st) => Ok(st),
                _ => Err(ClientError::UnexpectedResponse { op: "stop_hotspot" }),
            }
        }

        pub async fn test_all_proxies(
            &self,
            config: Config,
            credentials: HashMap<String, String>,
        ) -> Result<HashMap<Uuid, ProxyHealth>, ClientError> {
            let timeout = Duration::from_secs(60);
            match self
                .call_with_timeout(
                    RpcMethod::TestAllProxies {
                        config,
                        credentials,
                    },
                    timeout,
                )
                .await?
            {
                RpcValue::ProxyHealthMap(map) => Ok(map),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "test_all_proxies",
                }),
            }
        }

        pub async fn test_proxy_draft(
            &self,
            proxy: Proxy,
            password: Option<String>,
            test_url: String,
        ) -> Result<ProxyHealth, ClientError> {
            match self
                .call(RpcMethod::TestProxyDraft {
                    proxy,
                    password,
                    test_url,
                })
                .await?
            {
                RpcValue::ProxyHealth(h) => Ok(h),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "test_proxy_draft",
                }),
            }
        }

        pub async fn get_children_tree(
            &self,
            config: Config,
        ) -> Result<Vec<AppChildGroup>, ClientError> {
            match self.call(RpcMethod::GetChildrenTree { config }).await? {
                RpcValue::ChildrenTree(groups) => Ok(groups),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "get_children_tree",
                }),
            }
        }

        pub async fn ensure_firewall_rule(
            &self,
            exe_paths: Vec<String>,
        ) -> Result<(), ClientError> {
            match self
                .call(RpcMethod::EnsureFirewallRule { exe_paths })
                .await?
            {
                RpcValue::Ok => Ok(()),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "ensure_firewall_rule",
                }),
            }
        }

        pub async fn check_for_update(
            &self,
            current_version: String,
        ) -> Result<crate::updater::UpdateInfo, ClientError> {
            match self
                .call_with_timeout(
                    RpcMethod::CheckForUpdate { current_version },
                    Duration::from_secs(30),
                )
                .await?
            {
                RpcValue::UpdateInfo(info) => Ok(info),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "check_for_update",
                }),
            }
        }

        pub async fn install_update(
            &self,
            current_version: String,
            expected_version: Option<String>,
        ) -> Result<crate::updater::UpdateInstallResult, ClientError> {
            match self
                .call_with_timeout(
                    RpcMethod::InstallUpdate {
                        current_version,
                        expected_version,
                    },
                    Duration::from_secs(600),
                )
                .await?
            {
                RpcValue::UpdateInstall(res) => Ok(res),
                _ => Err(ClientError::UnexpectedResponse {
                    op: "install_update",
                }),
            }
        }

        pub async fn shutdown(&self) -> Result<(), ClientError> {
            match self.call(RpcMethod::Shutdown).await? {
                RpcValue::Ok => Ok(()),
                _ => Err(ClientError::UnexpectedResponse { op: "shutdown" }),
            }
        }
    }

    fn method_name(method: &RpcMethod) -> &'static str {
        match method {
            RpcMethod::Hello { .. } => "hello",
            RpcMethod::ApplyConfig { .. } => "apply_config",
            RpcMethod::StartEngine { .. } => "start_engine",
            RpcMethod::StopEngine => "stop_engine",
            RpcMethod::GetStatus => "get_status",
            RpcMethod::TestProxy { .. } => "test_proxy",
            RpcMethod::TestAllProxies { .. } => "test_all_proxies",
            RpcMethod::TestProxyDraft { .. } => "test_proxy_draft",
            RpcMethod::TestDnsServer { .. } => "test_dns_server",
            RpcMethod::GetHotspotStatus => "get_hotspot_status",
            RpcMethod::StartHotspot { .. } => "start_hotspot",
            RpcMethod::StopHotspot => "stop_hotspot",
            RpcMethod::GetChildrenTree { .. } => "get_children_tree",
            RpcMethod::EnsureFirewallRule { .. } => "ensure_firewall_rule",
            RpcMethod::CheckForUpdate { .. } => "check_for_update",
            RpcMethod::InstallUpdate { .. } => "install_update",
            RpcMethod::Shutdown => "shutdown",
        }
    }

    async fn open_pipe_with_timeout(
        pipe_name: &str,
        connect_timeout: Duration,
    ) -> Result<NamedPipeClient, ClientError> {
        let deadline = tokio::time::Instant::now() + connect_timeout;
        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(client) => return Ok(client),
                Err(err) => {
                    let raw = err.raw_os_error();
                    let retryable = raw == Some(ERROR_PIPE_BUSY.0 as i32)
                        || raw == Some(ERROR_FILE_NOT_FOUND.0 as i32)
                        || err.kind() == ErrorKind::NotFound;

                    if !retryable {
                        return Err(ClientError::Io(err));
                    }

                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(ClientError::ConnectTimeout {
                            pipe: pipe_name.to_string(),
                            timeout: connect_timeout,
                        });
                    }
                    let sleep_for = Duration::from_millis(25).min(deadline - now);
                    tokio::time::sleep(sleep_for).await;
                }
            }
        }
    }
}

#[cfg(windows)]
pub use win::{
    current_user_sid_string, ClientError, PipeClient, PipeServer, PipeServerConfig,
    DEFAULT_CALL_TIMEOUT, DEFAULT_CONNECT_TIMEOUT,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_validation_accepts_valid_sids_and_rejects_sddl_injection() {
        assert_eq!(validate_sid_str("S-1-5-18").unwrap(), "S-1-5-18");
        assert_eq!(validate_sid_str("S-1-5-32-544").unwrap(), "S-1-5-32-544");
        assert_eq!(
            validate_sid_str("S-1-5-21-3623811015-3361044348-30300820-1013").unwrap(),
            "S-1-5-21-3623811015-3361044348-30300820-1013"
        );

        assert_eq!(
            build_pipe_sddl(Some("S-1-5-21-100-200-300-1001")).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-100-200-300-1001)"
        );
        assert_eq!(
            build_pipe_sddl(None).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)"
        );

        for bad in [
            "",
            "SY",
            "IU",
            "s-1-5-18",
            "S-2-5-18",
            "S-1-",
            "S-1-5",
            "S-1-5--18",
            "S-1-5-18-",
            "S-1-5-abc",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5-18;O:SY",
            "S-1-5-18 ",
        ] {
            assert!(validate_sid_str(bad).is_err(), "expected `{bad}` to fail");
            assert!(build_pipe_sddl(Some(bad)).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn current_user_sid_is_valid_and_pipe_binds_with_dacl() {
        let sid = current_user_sid_string().unwrap();
        assert!(validate_sid_str(&sid).is_ok());

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (service_rt, _mock) = crate::runtime::ServiceRuntime::with_mock(
                pb_core::Config::default(),
                crate::protocol::ServiceMode::Standalone,
            )
            .unwrap();
            let service_rt = std::sync::Arc::new(service_rt);

            // Bind with explicit user SID
            let pipe_name_sid = format!(r"\\.\pipe\EasyProxyDaclTest_{}", uuid::Uuid::new_v4());
            let srv1 = PipeServer::bind(
                std::sync::Arc::clone(&service_rt),
                PipeServerConfig {
                    pipe_name: pipe_name_sid,
                    allowed_sid: Some(sid),
                    ..Default::default()
                },
            )
            .unwrap();
            drop(srv1);

            // Bind with IU fallback
            let pipe_name_iu = format!(r"\\.\pipe\EasyProxyDaclIuTest_{}", uuid::Uuid::new_v4());
            let srv2 = PipeServer::bind(
                service_rt,
                PipeServerConfig {
                    pipe_name: pipe_name_iu,
                    allowed_sid: None,
                    ..Default::default()
                },
            )
            .unwrap();
            drop(srv2);
        });
    }
}
