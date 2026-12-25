//! OS-independent core models, configuration, rule engine, process tracker,
//! dual-stack flow table, event bus, and interceptor trait contracts.

pub mod circuit_breaker;
pub mod config;
pub mod events;
pub mod flow;
pub mod graph_guard;
pub mod intercept;
pub mod rules;
pub mod tracker;

pub use circuit_breaker::{BreakerDecision, CircuitBreakerConfig, LoopCircuitBreaker};
pub use config::{
    clean_exe_path, normalize_exe_path, AppEntry, ChildRule, Config, ConfigError, DnsKind,
    DnsServer, DomainMode, HotspotBand, HotspotConfig, HotspotStatus, HotspotUdpPolicy, Ipv6Policy,
    NetworkAdapterInfo, NetworkAdapterKind, Proxy, ProxyKind, Settings, Target, CONFIG_VERSION,
    MAX_PROXY_CHAIN_HOPS,
};
pub use events::{
    ConnEvent, ConnState, DnsHealth, EngineStatus, Event, EventSink, ProxyHealth, ProxyHealthState,
    StatsSnapshot, UpdatePhase, UpdateProgress,
};
pub use flow::{ClientFlowKey, FlowEntry, FlowState, FlowTable, FlowTarget, RelayPeerKey};
pub use graph_guard::{
    analyze_routing_graph, is_ip_literal, is_likely_tun_adapter, validate_no_cycles, GraphIssue,
    GraphIssueCode, GraphReport, GraphSeverity,
};
pub use intercept::{Decider, Decision, InterceptCtx, InterceptHandle, Interceptor, NewConn};
pub use rules::RuleEngine;
pub use tracker::{AppChildGroup, ChildProcessNode, ProcessKey, ProcessTracker, TrackedProc};
