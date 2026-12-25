//! Privileged Easy-Proxy Windows service, elevated helper, and DACL-secured Named Pipe IPC.

pub mod credentials;
pub mod dns_win;
pub mod hotspot;
pub mod logging;
pub mod pipe;
pub mod protocol;
pub mod runtime;
pub mod updater;
pub mod win_service;

pub use credentials::ServiceCredentials;
pub use pipe::{build_pipe_sddl, validate_sid_str, PipeError, DEFAULT_PIPE_NAME};
#[cfg(windows)]
pub use pipe::{
    current_user_sid_string, ClientError, PipeClient, PipeServer, PipeServerConfig,
    DEFAULT_CALL_TIMEOUT, DEFAULT_CONNECT_TIMEOUT,
};
pub use protocol::{
    decode_frame, encode_frame, read_bounded_frame, FrameReadError, ProtocolError, RpcError,
    RpcFrame, RpcMethod, RpcRequest, RpcResponse, RpcValue, ServiceInfo, ServiceMode,
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
pub use runtime::ServiceRuntime;
pub use updater::{UpdateError, UpdateInfo, UpdateInstallResult};
pub use win_service::{
    resolve_effective_allowed_sid, ServiceLaunchParams, ALLOWED_USER_SID_VALUE,
    DEFAULT_SERVICE_NAME, SERVICE_REGISTRY_KEY,
};
