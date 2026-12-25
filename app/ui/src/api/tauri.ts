import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AddAppInput,
  AppChildGroup,
  AppPositionUpdate,
  BootstrapInfo,
  Config,
  ConnEvent,
  DeleteProxyMode,
  DnsHealth,
  DnsServerInput,
  EngineStatus,
  HotspotConfig,
  HotspotStatus,
  NetworkAdapterInfo,
  ParsedProxyInfo,
  ProcessEntry,
  ProxyHealth,
  ProxyInput,
  ServiceMode,
  StatsSnapshot,
  Target,
  UpdateInfo,
  UpdateInstallResult,
  UpdateProgress,
} from '../types';
import { normalizeExeKey } from '../utils/format';

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && typeof window.__TAURI_INTERNALS__ !== 'undefined';
}

const DEFAULT_PREVIEW_CONFIG: Config = {
  version: 1,
  proxies: [],
  apps: [],
  settings: {
    default_target: { type: 'direct' },
    proxy_lan: false,
    bypass_cidrs: [],
    block_quic_for_proxied: true,
    ipv6_policy_for_proxied: 'redirect',
    domain_mode: 'auto',
    sniff_timeout_ms: 200,
    sniff_skip_ports: [21, 22, 23, 25, 110, 143, 587, 3306],
    fail_closed: true,
    start_engine_on_launch: false,
    autostart_with_windows: false,
    minimize_to_tray: true,
    health_check_interval_secs: 60,
    auto_check_updates: true,
    language: 'system',
    theme: 'system',
    test_url: 'http://cp.cloudflare.com/generate_204',
  },
};

const DEFAULT_PREVIEW_ADAPTERS: NetworkAdapterInfo[] = [
  {
    id: '{PREVIEW-WIFI-01}',
    name: 'Wi-Fi',
    description: 'Intel(R) Wi-Fi 6E AX211 160MHz',
    kind: 'wifi',
    is_up: true,
    if_index_v4: 12,
    if_index_v6: 12,
    ipv4_addrs: ['192.168.1.42'],
    ipv6_addrs: [],
    gateways: ['192.168.1.1'],
    mac_address: 'A4-5E-60-11-22-33',
    link_speed_mbps: 866,
  },
  {
    id: '{PREVIEW-ETH-02}',
    name: 'Ethernet',
    description: 'Realtek PCIe 2.5GbE Family Controller',
    kind: 'ethernet',
    is_up: true,
    if_index_v4: 7,
    if_index_v6: 7,
    ipv4_addrs: ['10.0.0.15'],
    ipv6_addrs: [],
    gateways: ['10.0.0.1'],
    mac_address: 'D8-BB-C1-44-55-66',
    link_speed_mbps: 1000,
  },
];

export const api = {
  async getBootstrap(): Promise<BootstrapInfo> {
    if (!isTauriRuntime()) {
      return {
        app_version: '0.1.0',
        config: DEFAULT_PREVIEW_CONFIG,
        status: { state: 'stopped' },
        elevated: false,
        service_connected: false,
        service_mode: null,
        config_path: 'preview://config.json',
        recovery_notice: null,
        logs_dir: 'preview://logs',
        autostart_enabled: false,
        proxy_health: {},
        network_adapters: DEFAULT_PREVIEW_ADAPTERS,
      };
    }
    return invoke<BootstrapInfo>('get_bootstrap');
  },

  async listNetworkAdapters(): Promise<NetworkAdapterInfo[]> {
    if (!isTauriRuntime()) {
      return DEFAULT_PREVIEW_ADAPTERS;
    }
    return invoke<NetworkAdapterInfo[]>('list_network_adapters');
  },

  async setProxyAdapter(proxyId: string, adapterId: string | null): Promise<Config> {
    if (!isTauriRuntime()) {
      return {
        ...DEFAULT_PREVIEW_CONFIG,
        proxies: DEFAULT_PREVIEW_CONFIG.proxies.map((p) =>
          p.id === proxyId ? { ...p, adapter_id: adapterId, ...(adapterId ? { upstream_proxy_id: null } : {}) } : p,
        ),
      };
    }
    return invoke<Config>('set_proxy_adapter', { proxyId, adapterId });
  },

  async setProxyUpstream(proxyId: string, upstreamProxyId: string | null): Promise<Config> {
    if (!isTauriRuntime()) {
      return {
        ...DEFAULT_PREVIEW_CONFIG,
        proxies: DEFAULT_PREVIEW_CONFIG.proxies.map((p) =>
          p.id === proxyId
            ? { ...p, upstream_proxy_id: upstreamProxyId, ...(upstreamProxyId ? { adapter_id: null } : {}) }
            : p,
        ),
      };
    }
    return invoke<Config>('set_proxy_upstream', { proxyId, upstreamProxyId });
  },

  async addDnsServer(input: DnsServerInput): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('add_dns_server', { input });
  },

  async updateDnsServer(id: string, input: DnsServerInput): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('update_dns_server', { id, input });
  },

  async deleteDnsServer(id: string): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('delete_dns_server', { id });
  },

  async setDnsRouteVia(dnsId: string, routeVia: Target): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_dns_route_via', { dnsId, routeVia });
  },

  async setDefaultDns(dnsId: string | null): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_default_dns', { dnsId });
  },

  async setProxyDns(proxyId: string, dnsId: string | null): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_proxy_dns', { proxyId, dnsId });
  },

  async setAppDns(appId: string, dnsId: string | null): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_app_dns', { appId, dnsId });
  },

  async setAdapterDns(adapterId: string, dnsId: string | null): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_adapter_dns', { adapterId, dnsId });
  },

  async testDnsServer(id: string): Promise<DnsHealth> {
    if (!isTauriRuntime()) {
      return {
        ok: true,
        latency_ms: 24,
        resolved_ip: '93.184.216.34',
        error: null,
        checked_at: new Date().toISOString(),
      };
    }
    return invoke<DnsHealth>('test_dns_server', { id });
  },

  async getHotspotStatus(): Promise<HotspotStatus> {
    if (!isTauriRuntime()) {
      return {
        supported: true,
        active: false,
        ssid: 'Easy-Proxy-AP',
        band: 'auto',
        adapter_id: null,
        adapter_name: null,
        subnet_cidr: '192.168.137.0/24',
        client_count: 0,
        source_adapter_id: null,
        error: null,
      };
    }
    return invoke<HotspotStatus>('get_hotspot_status');
  },

  async saveHotspotConfig(config: HotspotConfig, passphrase?: string | null): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('save_hotspot_config', {
      config,
      passphrase: passphrase ?? null,
    });
  },

  async setHotspotSourceAdapter(adapterId: string | null): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_hotspot_source_adapter', { adapterId });
  },

  async setHotspotProxyTarget(target: Target): Promise<Config> {
    if (!isTauriRuntime()) return DEFAULT_PREVIEW_CONFIG;
    return invoke<Config>('set_hotspot_proxy_target', { target });
  },

  async startHotspot(config: HotspotConfig, passphrase?: string | null): Promise<HotspotStatus> {
    if (!isTauriRuntime()) {
      return {
        supported: true,
        active: true,
        ssid: config.ssid ?? 'Easy-Proxy-AP',
        band: config.band,
        adapter_id: '{PREVIEW-AP-01}',
        adapter_name: 'Local Area Connection* 10',
        subnet_cidr: '192.168.137.0/24',
        client_count: 0,
        source_adapter_id: config.source_adapter_id ?? null,
        error: null,
      };
    }
    return invoke<HotspotStatus>('start_hotspot', {
      config,
      passphrase: passphrase ?? null,
    });
  },

  async stopHotspot(): Promise<HotspotStatus> {
    if (!isTauriRuntime()) {
      return {
        supported: true,
        active: false,
        ssid: 'Easy-Proxy-AP',
        band: 'auto',
        adapter_id: null,
        adapter_name: null,
        subnet_cidr: null,
        client_count: 0,
        source_adapter_id: null,
        error: null,
      };
    }
    return invoke<HotspotStatus>('stop_hotspot');
  },

  async getConfig(): Promise<Config> {
    return invoke<Config>('get_config');
  },

  async saveConfig(config: Config): Promise<Config> {
    return invoke<Config>('save_config', { config });
  },

  async listProcesses(includeSystem: boolean): Promise<ProcessEntry[]> {
    if (!isTauriRuntime()) return [];
    return invoke<ProcessEntry[]>('list_processes', { includeSystem });
  },

  async getIcon(exePath: string): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return invoke<string | null>('get_icon', { exePath });
  },

  async pickExecutable(): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    return invoke<string | null>('pick_executable');
  },

  async importProxyUrl(url: string): Promise<ParsedProxyInfo> {
    return invoke<ParsedProxyInfo>('import_proxy_url', { url });
  },

  async addProxy(input: ProxyInput): Promise<Config> {
    return invoke<Config>('add_proxy', { input });
  },

  async updateProxy(id: string, input: ProxyInput): Promise<Config> {
    return invoke<Config>('update_proxy', { id, input });
  },

  async deleteProxy(id: string, mode: DeleteProxyMode): Promise<Config> {
    return invoke<Config>('delete_proxy', { id, mode });
  },

  async testProxy(id: string): Promise<ProxyHealth> {
    return invoke<ProxyHealth>('test_proxy', { id });
  },

  async testProxyDraft(input: ProxyInput, existingProxyId?: string | null): Promise<ProxyHealth> {
    return invoke<ProxyHealth>('test_proxy_draft', {
      input,
      existingProxyId: existingProxyId ?? null,
    });
  },

  async addApps(entries: AddAppInput[]): Promise<Config> {
    return invoke<Config>('add_apps', { entries });
  },

  async removeApp(appId: string): Promise<Config> {
    return invoke<Config>('remove_app', { appId });
  },

  async setAppTarget(appId: string, target: Target): Promise<Config> {
    return invoke<Config>('set_app_target', { appId, target });
  },

  async setDefaultTarget(target: Target): Promise<Config> {
    if (!isTauriRuntime()) {
      return {
        ...DEFAULT_PREVIEW_CONFIG,
        settings: {
          ...DEFAULT_PREVIEW_CONFIG.settings,
          default_target: target,
        },
      };
    }
    return invoke<Config>('set_default_target', { target });
  },

  async setAppChildren(appId: string, includeChildren: boolean): Promise<Config> {
    return invoke<Config>('set_app_children', { appId, includeChildren });
  },

  async setAppPositions(positions: AppPositionUpdate[]): Promise<Config> {
    return invoke<Config>('set_app_positions', { positions });
  },

  async getAppChildrenTree(): Promise<AppChildGroup[]> {
    if (!isTauriRuntime()) return [];
    return invoke<AppChildGroup[]>('get_app_children_tree');
  },

  async setChildRule(
    parentAppId: string,
    exePath: string,
    displayName: string | null,
    target: Target,
  ): Promise<Config> {
    if (!isTauriRuntime()) {
      return {
        ...DEFAULT_PREVIEW_CONFIG,
        apps: DEFAULT_PREVIEW_CONFIG.apps.map((app) => {
          if (app.id !== parentAppId) return app;
          const existing = app.child_rules ?? [];
          const norm = normalizeExeKey(exePath);
          const idx = existing.findIndex((r) => normalizeExeKey(r.exe_path) === norm);
          const resolvedName =
            displayName?.trim() || exePath.split(/[\\/]/).pop() || exePath;
          const nextRules =
            idx >= 0
              ? existing.map((r, i) =>
                  i === idx
                    ? { ...r, exe_path: exePath, display_name: resolvedName, target }
                    : r,
                )
              : [
                  ...existing,
                  {
                    id: `preview-${Date.now()}`,
                    exe_path: exePath,
                    display_name: resolvedName,
                    target,
                  },
                ];
          return { ...app, child_rules: nextRules };
        }),
      };
    }
    return invoke<Config>('set_child_rule', {
      parentAppId,
      exePath,
      displayName,
      target,
    });
  },

  async removeChildRule(parentAppId: string, ruleId: string): Promise<Config> {
    if (!isTauriRuntime()) {
      return {
        ...DEFAULT_PREVIEW_CONFIG,
        apps: DEFAULT_PREVIEW_CONFIG.apps.map((app) =>
          app.id === parentAppId
            ? {
                ...app,
                child_rules: (app.child_rules ?? []).filter((r) => r.id !== ruleId),
              }
            : app,
        ),
      };
    }
    return invoke<Config>('remove_child_rule', { parentAppId, ruleId });
  },

  async engineStart(): Promise<EngineStatus> {
    return invoke<EngineStatus>('engine_start');
  },

  async engineStop(): Promise<EngineStatus> {
    return invoke<EngineStatus>('engine_stop');
  },

  async engineStatus(): Promise<EngineStatus> {
    return invoke<EngineStatus>('engine_status');
  },

  async startPrivilegedService(): Promise<BootstrapInfo> {
    if (!isTauriRuntime()) {
      return this.getBootstrap();
    }
    return invoke<BootstrapInfo>('start_privileged_service');
  },

  async restartAsAdmin(): Promise<void> {
    if (!isTauriRuntime()) return;
    return invoke<void>('restart_as_admin');
  },

  async getProxyHealthMap(): Promise<Record<string, ProxyHealth>> {
    if (!isTauriRuntime()) return {};
    return invoke<Record<string, ProxyHealth>>('get_proxy_health_map');
  },

  async testAllProxies(): Promise<Record<string, ProxyHealth>> {
    if (!isTauriRuntime()) return {};
    return invoke<Record<string, ProxyHealth>>('test_all_proxies');
  },

  async getAutostartEnabled(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return invoke<boolean>('get_autostart_enabled');
  },

  async setAutostartEnabled(enabled: boolean): Promise<Config> {
    if (!isTauriRuntime()) {
      return {
        ...DEFAULT_PREVIEW_CONFIG,
        settings: {
          ...DEFAULT_PREVIEW_CONFIG.settings,
          autostart_with_windows: enabled,
        },
      };
    }
    return invoke<Config>('set_autostart_enabled', { enabled });
  },

  async openLogsFolder(): Promise<void> {
    if (!isTauriRuntime()) return;
    return invoke<void>('open_logs_folder');
  },

  async getLogsDir(): Promise<string> {
    if (!isTauriRuntime()) return 'preview://logs';
    return invoke<string>('get_logs_dir');
  },

  async exportConfigDialog(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    return invoke<boolean>('export_config_dialog');
  },

  async importConfigDialog(): Promise<Config | null> {
    if (!isTauriRuntime()) return null;
    return invoke<Config | null>('import_config_dialog');
  },

  async ensureFirewallRule(): Promise<void> {
    if (!isTauriRuntime()) return;
    return invoke<void>('ensure_firewall_rule');
  },

  async checkForUpdate(): Promise<UpdateInfo> {
    if (!isTauriRuntime()) {
      return {
        available: false,
        current_version: '0.1.0',
        latest_version: '0.1.0',
        notes: null,
        pub_date: null,
        download_url: null,
        silent_supported: false,
      };
    }
    return invoke<UpdateInfo>('check_for_update');
  },

  async installUpdate(expectedVersion?: string | null): Promise<UpdateInstallResult> {
    if (!isTauriRuntime()) {
      return {
        version: expectedVersion ?? '0.1.0',
        silent: false,
        installer_pid: null,
      };
    }
    return invoke<UpdateInstallResult>('install_update', {
      expectedVersion: expectedVersion ?? null,
    });
  },

  async subscribeEvents(handlers: {
    onEngineState: (status: EngineStatus) => void;
    onConnectionsBatch: (batch: ConnEvent[]) => void;
    onStats: (stats: StatsSnapshot) => void;
    onProxyHealth: (payload: { id: string; health: ProxyHealth }) => void;
    onHotspotStatus?: (status: HotspotStatus) => void;
    onWarning: (message: string) => void;
    onServiceStatus?: (payload: {
      service_connected: boolean;
      service_mode: ServiceMode | null;
    }) => void;
    onUpdateProgress?: (progress: UpdateProgress) => void;
  }): Promise<() => void> {
    if (!isTauriRuntime()) return () => {};
    const unlisteners: UnlistenFn[] = await Promise.all([
      listen<EngineStatus>('easy-proxy://engine-state', (e) => handlers.onEngineState(e.payload)),
      listen<ConnEvent[]>('easy-proxy://connections-batch', (e) =>
        handlers.onConnectionsBatch(e.payload),
      ),
      listen<StatsSnapshot>('easy-proxy://stats', (e) => handlers.onStats(e.payload)),
      listen<{ id: string; health: ProxyHealth }>('easy-proxy://proxy-health', (e) =>
        handlers.onProxyHealth(e.payload),
      ),
      listen<HotspotStatus>('easy-proxy://hotspot-status', (e) =>
        handlers.onHotspotStatus?.(e.payload),
      ),
      listen<string>('easy-proxy://warning', (e) => handlers.onWarning(e.payload)),
      listen<{ service_connected: boolean; service_mode: ServiceMode | null }>(
        'easy-proxy://service-status',
        (e) => handlers.onServiceStatus?.(e.payload),
      ),
      listen<UpdateProgress>('easy-proxy://update-progress', (e) =>
        handlers.onUpdateProgress?.(e.payload),
      ),
    ]);
    return () => {
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  },
};
