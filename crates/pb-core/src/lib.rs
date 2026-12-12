//! OS-independent core models, configuration, rule engine, process tracker,
//! dual-stack flow table, event bus, and interceptor trait contracts.

pub mod config;
pub mod events;
pub mod flow;
pub mod intercept;
pub mod rules;
pub mod tracker;

pub use config::{
    normalize_exe_path, AppEntry, Config, ConfigError, DomainMode, Ipv6Policy, Proxy, ProxyKind,
    Settings, Target, CONFIG_VERSION,
};
pub use events::{
    ConnEvent, ConnState, EngineStatus, Event, EventSink, ProxyHealth, ProxyHealthState,
    StatsSnapshot,
};
pub use flow::{ClientFlowKey, FlowEntry, FlowState, FlowTable, RelayPeerKey};
pub use intercept::{Decider, Decision, InterceptCtx, InterceptHandle, Interceptor, NewConn};
pub use rules::RuleEngine;
pub use tracker::{ProcessKey, ProcessTracker, TrackedProc};
