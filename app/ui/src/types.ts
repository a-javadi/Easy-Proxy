export type ProxyKind = 'socks5' | 'http';
export type DnsKind = 'udp' | 'tcp' | 'doh' | 'dot';
export type HotspotBand = 'auto' | 'ghz24' | 'ghz5';
export type HotspotUdpPolicy = 'block' | 'direct';

export interface HotspotConfig {
  enabled: boolean;
  source_adapter_id?: string | null;
  ssid?: string | null;
  credential_key?: string | null;
  band: HotspotBand;
  proxy_target: Target;
  client_udp_policy: HotspotUdpPolicy;
  dns_server_id?: string | null;
}

export interface HotspotStatus {
  supported: boolean;
  active: boolean;
  ssid: string | null;
  band: HotspotBand;
  adapter_id: string | null;
  adapter_name: string | null;
  subnet_cidr: string | null;
  client_count: number;
  source_adapter_id: string | null;
  error: string | null;
}

export interface DnsServer {
  id: string;
  name: string;
  kind: DnsKind;
  endpoint: string;
  port?: number | null;
  tls_server_name?: string | null;
  route_via: Target;
}

export interface DnsServerInput {
  name: string;
  kind: DnsKind;
  endpoint: string;
  port?: number | null;
  tls_server_name?: string | null;
  route_via: Target;
}

export interface DnsHealth {
  ok: boolean;
  latency_ms: number | null;
  resolved_ip: string | null;
  error: string | null;
  checked_at: string;
}

export type NetworkAdapterKind = 'wifi' | 'ethernet' | 'virtual' | 'tunnel' | 'other';

export interface NetworkAdapterInfo {
  id: string;
  name: string;
  description: string;
  kind: NetworkAdapterKind;
  is_up: boolean;
  if_index_v4: number | null;
  if_index_v6: number | null;
  ipv4_addrs: string[];
  ipv6_addrs: string[];
  gateways: string[];
  mac_address: string | null;
  link_speed_mbps: number | null;
}

export interface Proxy {
  id: string;
  name: string;
  kind: ProxyKind;
  host: string;
  port: number;
  username?: string;
  credential_key?: string;
  adapter_id?: string | null;
  upstream_proxy_id?: string | null;
  dns_server_id?: string | null;
}

export type Target =
  | { type: 'direct' }
  | { type: 'block' }
  | { type: 'proxy'; proxy_id: string }
  | { type: 'adapter'; adapter_id: string };

export interface ChildRule {
  id: string;
  exe_path: string;
  display_name: string;
  target: Target;
}

export interface AppEntry {
  id: string;
  exe_path: string;
  display_name: string;
  include_children: boolean;
  target: Target;
  canvas?: [number, number];
  child_rules?: ChildRule[];
  dns_server_id?: string | null;
}

export interface ChildProcessNode {
  exe_path: string;
  exe_key: string;
  display_name: string;
  parent_exe_path: string | null;
  depth: number;
  active_pids: number[];
  is_running: boolean;
  last_seen: string;
  override_rule_id: string | null;
  effective_target: Target;
  has_global_rule: boolean;
}

export interface AppChildGroup {
  app_id: string;
  children: ChildProcessNode[];
}

export type Ipv6Policy = 'redirect' | 'block' | 'direct';
export type DomainMode = 'auto' | 'ip_only';

export interface Settings {
  default_target: Target;
  proxy_lan: boolean;
  bypass_cidrs: string[];
  block_quic_for_proxied: boolean;
  ipv6_policy_for_proxied: Ipv6Policy;
  domain_mode: DomainMode;
  sniff_timeout_ms: number;
  sniff_skip_ports: number[];
  fail_closed: boolean;
  start_engine_on_launch: boolean;
  autostart_with_windows: boolean;
  minimize_to_tray?: boolean;
  health_check_interval_secs?: number;
  auto_check_updates?: boolean;
  default_dns_id?: string | null;
  language: string;
  theme: string;
  test_url: string;
}

export interface Config {
  version: number;
  proxies: Proxy[];
  apps: AppEntry[];
  dns_servers?: DnsServer[];
  adapter_dns?: Record<string, string>;
  hotspot?: HotspotConfig;
  settings: Settings;
}

export type EngineStatus =
  | { state: 'stopped' }
  | { state: 'starting' }
  | { state: 'running' }
  | { state: 'error'; message: string };

export type ProxyHealthState = 'unknown' | 'ok' | 'slow' | 'down';

export interface ProxyHealth {
  state: ProxyHealthState;
  ok: boolean;
  latency_ms: number | null;
  error: string | null;
  checked_at: string;
}

export interface ProcessEntry {
  exe_path: string;
  display_name: string;
  pids: number[];
  is_system: boolean;
}

export type ConnState = 'opened' | 'updated' | 'closed' | 'blocked' | 'failed';

export interface ConnEvent {
  id: number;
  ts: string;
  pid: number;
  app_id: string | null;
  exe: string;
  dst: string;
  domain: string | null;
  target: Target;
  state: ConnState;
  bytes_up: number;
  bytes_down: number;
  error: string | null;
}

export interface StatsSnapshot {
  active_flows: number;
  total_connections: number;
  total_blocked: number;
  total_bytes_up: number;
  total_bytes_down: number;
}

export type ServiceMode = 'service' | 'helper' | 'in_process';

export interface BootstrapInfo {
  app_version: string;
  config: Config;
  status: EngineStatus;
  elevated: boolean;
  service_connected: boolean;
  service_mode: ServiceMode | null;
  config_path: string;
  recovery_notice: string | null;
  logs_dir: string;
  autostart_enabled: boolean;
  proxy_health: Record<string, ProxyHealth>;
  network_adapters: NetworkAdapterInfo[];
}

export interface ProxyInput {
  name: string;
  kind: ProxyKind;
  host: string;
  port: number;
  username?: string | null;
  password?: string | null;
  adapter_id?: string | null;
  upstream_proxy_id?: string | null;
  dns_server_id?: string | null;
}

export type DeleteProxyMode = 'remove_edges' | 'block_apps';

export interface ParsedProxyInfo {
  kind: ProxyKind;
  host: string;
  port: number;
  username: string | null;
  password: string | null;
  suggested_name: string;
}

export interface AddAppInput {
  exe_path: string;
  display_name?: string | null;
}

export interface AppPositionUpdate {
  app_id: string;
  x: number;
  y: number;
}

export type UpdatePhase =
  | 'checking'
  | 'downloading'
  | 'verifying'
  | 'staging'
  | 'launching_installer';

export interface UpdateProgress {
  phase: UpdatePhase;
  version: string | null;
  downloaded_bytes: number;
  total_bytes: number | null;
}

export interface UpdateInfo {
  available: boolean;
  current_version: string;
  latest_version: string | null;
  notes: string | null;
  pub_date: string | null;
  download_url: string | null;
  silent_supported: boolean;
}

export interface UpdateInstallResult {
  version: string;
  silent: boolean;
  installer_pid: number | null;
}

export interface CommandError {
  code: string;
  message: string;
}

export function isCommandError(err: unknown): err is CommandError {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    'message' in err &&
    typeof (err as CommandError).code === 'string' &&
    typeof (err as CommandError).message === 'string'
  );
}
