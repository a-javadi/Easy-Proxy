import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AddAppInput,
  AppPositionUpdate,
  BootstrapInfo,
  Config,
  ConnEvent,
  DeleteProxyMode,
  EngineStatus,
  ParsedProxyInfo,
  ProcessEntry,
  ProxyHealth,
  ProxyInput,
  StatsSnapshot,
  Target,
} from '../types';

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
    language: 'system',
    theme: 'system',
    test_url: 'http://cp.cloudflare.com/generate_204',
  },
};

export const api = {
  async getBootstrap(): Promise<BootstrapInfo> {
    if (!isTauriRuntime()) {
      return {
        config: DEFAULT_PREVIEW_CONFIG,
        status: { state: 'stopped' },
        elevated: false,
        config_path: 'preview://config.json',
        recovery_notice: null,
        logs_dir: 'preview://logs',
        autostart_enabled: false,
        proxy_health: {},
      };
    }
    return invoke<BootstrapInfo>('get_bootstrap');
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

  async engineStart(): Promise<EngineStatus> {
    return invoke<EngineStatus>('engine_start');
  },

  async engineStop(): Promise<EngineStatus> {
    return invoke<EngineStatus>('engine_stop');
  },

  async engineStatus(): Promise<EngineStatus> {
    return invoke<EngineStatus>('engine_status');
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

  async subscribeEvents(handlers: {
    onEngineState: (status: EngineStatus) => void;
    onConnectionsBatch: (batch: ConnEvent[]) => void;
    onStats: (stats: StatsSnapshot) => void;
    onProxyHealth: (payload: { id: string; health: ProxyHealth }) => void;
    onWarning: (message: string) => void;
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
      listen<string>('easy-proxy://warning', (e) => handlers.onWarning(e.payload)),
    ]);
    return () => {
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  },
};
