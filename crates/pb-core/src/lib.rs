//! OS-independent core models, configuration, rule engine, process tracker,
//! dual-stack flow table, event bus, and interceptor trait contracts.

pub mod config;
pub mod events;
pub mod flow;
pub mod intercept;
pub mod rules;
pub mod tracker;

pub use config::{
    clean_exe_path, normalize_exe_path, AppEntry, ChildRule, Config, ConfigError, DomainMode,
    Ipv6Policy, NetworkAdapterInfo, NetworkAdapterKind, Proxy, ProxyKind, Settings, Target,
    CONFIG_VERSION,
};
pub use events::{
    ConnEvent, ConnState, EngineStatus, Event, EventSink, ProxyHealth, ProxyHealthState,
    StatsSnapshot, UpdatePhase, UpdateProgress,
};
pub use flow::{ClientFlowKey, FlowEntry, FlowState, FlowTable, FlowTarget, RelayPeerKey};
pub use intercept::{Decider, Decision, InterceptCtx, InterceptHandle, Interceptor, NewConn};
pub use rules::RuleEngine;
pub use tracker::{AppChildGroup, ChildProcessNode, ProcessKey, ProcessTracker, TrackedProc};
