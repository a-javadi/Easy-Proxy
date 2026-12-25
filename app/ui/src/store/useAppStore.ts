import { create } from 'zustand';
import { api } from '../api/tauri';
import i18n, {
  applyDocumentLanguage,
  applyDocumentTheme,
  resolveEffectiveLanguage,
} from '../i18n';
import {
  isCommandError,
  type AddAppInput,
  type AppPositionUpdate,
  type ChildProcessNode,
  type Config,
  type ConnEvent,
  type DeleteProxyMode,
  type DnsHealth,
  type DnsServerInput,
  type EngineStatus,
  type HotspotConfig,
  type HotspotStatus,
  type NetworkAdapterInfo,
  type ProxyHealth,
  type ProxyInput,
  type ServiceMode,
  type Settings,
  type StatsSnapshot,
  type Target,
  type UpdateInfo,
  type UpdateProgress,
} from '../types';
import { normalizeExeKey } from '../utils/format';

export type BannerKind = 'error' | 'warning' | 'info' | 'success';

export interface AppBanner {
  id: string;
  kind: BannerKind;
  code?: string;
  message: string;
}

export type ViewMode = 'canvas' | 'list';

const MAX_CONNECTIONS = 5000;
const HIGHLIGHT_DURATION_MS = 3200;

interface AppStore {
  initialized: boolean;
  appVersion: string;
  config: Config | null;
  status: EngineStatus;
  elevated: boolean;
  serviceConnected: boolean;
  serviceMode: ServiceMode | null;
  configPath: string;
  logsDir: string;
  autostartEnabled: boolean;
  busyEngine: boolean;
  busyService: boolean;
  viewMode: ViewMode;
  iconCache: Record<string, string | null>;
  childTreeByApp: Record<string, ChildProcessNode[]>;
  networkAdapters: NetworkAdapterInfo[];
  loadingAdapters: boolean;
  proxyHealth: Record<string, ProxyHealth>;
  testingProxyIds: Record<string, boolean>;
  testingAllProxies: boolean;
  dnsHealth: Record<string, DnsHealth>;
  testingDnsIds: Record<string, boolean>;
  hotspotStatus: HotspotStatus | null;
  busyHotspot: boolean;
  stats: StatsSnapshot | null;
  recentConnections: ConnEvent[];
  connectionsPaused: boolean;
  highlightedAppId: string | null;
  activeAppTimestamps: Record<string, number>;
  defaultActiveTimestamp: number;
  loopGuardExes: Record<string, boolean>;
  banners: AppBanner[];
  lastError: { code: string; message: string } | null;
  updateInfo: UpdateInfo | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  updateProgress: UpdateProgress | null;
  updateError: { code: string; message: string } | null;
  updateBannerDismissed: boolean;

  initialize: () => Promise<() => void>;
  setViewMode: (mode: ViewMode) => void;
  dismissBanner: (id: string) => void;
  clearError: () => void;
  ensureIcon: (exePath: string) => void;

  setConnectionsPaused: (paused: boolean) => void;
  clearConnections: () => void;
  highlightApp: (appId: string | null) => void;

  startEngine: () => Promise<void>;
  stopEngine: () => Promise<void>;
  startPrivilegedService: () => Promise<void>;
  restartAsAdmin: () => Promise<void>;
  ensureFirewallRule: () => Promise<void>;

  addApps: (entries: AddAppInput[]) => Promise<void>;
  removeApp: (appId: string) => Promise<void>;
  setAppTarget: (appId: string, target: Target) => Promise<void>;
  setDefaultTarget: (target: Target) => Promise<void>;
  setAppChildren: (appId: string, includeChildren: boolean) => Promise<void>;
  setAppPositions: (positions: AppPositionUpdate[]) => Promise<void>;
  refreshChildTree: () => Promise<void>;
  setChildRule: (
    parentAppId: string,
    exePath: string,
    displayName: string | null,
    target: Target,
  ) => Promise<void>;
  removeChildRule: (parentAppId: string, ruleId: string) => Promise<void>;

  addProxy: (input: ProxyInput) => Promise<void>;
  updateProxy: (id: string, input: ProxyInput) => Promise<void>;
  setProxyAdapter: (proxyId: string, adapterId: string | null) => Promise<void>;
  setProxyUpstream: (proxyId: string, upstreamProxyId: string | null) => Promise<void>;
  deleteProxy: (id: string, mode: DeleteProxyMode) => Promise<void>;
  refreshNetworkAdapters: () => Promise<void>;
  testProxy: (id: string) => Promise<ProxyHealth | null>;
  testAllProxies: () => Promise<Record<string, ProxyHealth> | null>;

  addDnsServer: (input: DnsServerInput) => Promise<void>;
  updateDnsServer: (id: string, input: DnsServerInput) => Promise<void>;
  deleteDnsServer: (id: string) => Promise<void>;
  setDnsRouteVia: (dnsId: string, routeVia: Target) => Promise<void>;
  setDefaultDns: (dnsId: string | null) => Promise<void>;
  setProxyDns: (proxyId: string, dnsId: string | null) => Promise<void>;
  setAppDns: (appId: string, dnsId: string | null) => Promise<void>;
  setAdapterDns: (adapterId: string, dnsId: string | null) => Promise<void>;
  testDnsServer: (id: string) => Promise<DnsHealth | null>;

  refreshHotspotStatus: () => Promise<void>;
  saveHotspotConfig: (config: HotspotConfig, passphrase?: string | null) => Promise<void>;
  setHotspotSourceAdapter: (adapterId: string | null) => Promise<void>;
  setHotspotProxyTarget: (target: Target) => Promise<void>;
  startHotspot: (config: HotspotConfig, passphrase?: string | null) => Promise<void>;
  stopHotspot: () => Promise<void>;

  updateSettings: (partial: Partial<Settings>) => Promise<void>;
  setAutostartEnabled: (enabled: boolean) => Promise<void>;
  openLogsFolder: () => Promise<void>;
  exportConfigDialog: () => Promise<boolean>;
  importConfigDialog: () => Promise<Config | null>;
  checkForUpdate: (silent?: boolean) => Promise<UpdateInfo | null>;
  installUpdate: () => Promise<void>;
  dismissUpdateBanner: () => void;
}

const inflightIcons = new Set<string>();

// O(1) index tracking for the 5,000-row chronological connection ring buffer.
const connSlotMap = new Map<number, number>();
let connBaseSlot = 0;
let highlightTimer: number | null = null;

function normalizeConfig(cfg: Config): Config {
  return {
    ...cfg,
    apps: (cfg.apps ?? []).map((app) => ({
      ...app,
      child_rules: app.child_rules ?? [],
    })),
    settings: {
      ...cfg.settings,
      default_target: cfg.settings.default_target ?? { type: 'direct' },
      minimize_to_tray: cfg.settings.minimize_to_tray ?? true,
      health_check_interval_secs: cfg.settings.health_check_interval_secs ?? 60,
      auto_check_updates: cfg.settings.auto_check_updates ?? true,
    },
  };
}

function mergeConnEvent(prev: ConnEvent, next: ConnEvent): ConnEvent {
  return {
    ...next,
    ts: prev.ts || next.ts,
    domain: next.domain ?? prev.domain,
    app_id: next.app_id ?? prev.app_id,
    exe: next.exe || prev.exe,
    bytes_up: Math.max(prev.bytes_up, next.bytes_up),
    bytes_down: Math.max(prev.bytes_down, next.bytes_down),
    error: next.error ?? prev.error,
  };
}

function applyConnectionsBatch(prev: ConnEvent[], batch: ConnEvent[]): ConnEvent[] {
  const next = prev.slice();

  for (const ev of batch) {
    const slot = connSlotMap.get(ev.id);
    if (slot !== undefined) {
      const idx = slot - connBaseSlot;
      if (idx >= 0 && idx < next.length && next[idx].id === ev.id) {
        next[idx] = mergeConnEvent(next[idx], ev);
        continue;
      }
    }
    const newSlot = connBaseSlot + next.length;
    connSlotMap.set(ev.id, newSlot);
    next.push(ev);
  }

  if (next.length > MAX_CONNECTIONS) {
    const excess = next.length - MAX_CONNECTIONS;
    for (let i = 0; i < excess; i++) {
      const evicted = next[i];
      if (connSlotMap.get(evicted.id) === connBaseSlot + i) {
        connSlotMap.delete(evicted.id);
      }
    }
    connBaseSlot += excess;
    return next.slice(excess);
  }

  return next;
}

function extractError(err: unknown): { code: string; message: string } {
  if (isCommandError(err)) {
    return { code: err.code, message: err.message };
  }
  if (err instanceof Error) {
    return { code: 'GENERIC', message: err.message };
  }
  return { code: 'GENERIC', message: String(err) };
}

function pushUniqueBanner(list: AppBanner[], next: AppBanner): AppBanner[] {
  const filtered = list.filter((b) => b.id !== next.id);
  return [next, ...filtered].slice(0, 6);
}

function classifyEngineErrorCode(code: string, message: string): string {
  if (code === 'DRIVER_LOAD_FAILED' || code === 'WATCHDOG_FIRED') {
    return code;
  }
  const lower = message.toLowerCase();
  if (lower.includes('watchdog')) {
    return 'WATCHDOG_FIRED';
  }
  if (lower.includes('windivert') || lower.includes('driver')) {
    return 'DRIVER_LOAD_FAILED';
  }
  return code || 'ENGINE_ERROR';
}

export const useAppStore = create<AppStore>((set, get) => ({
  initialized: false,
  appVersion: '0.1.0',
  config: null,
  status: { state: 'stopped' },
  elevated: false,
  serviceConnected: false,
  serviceMode: null,
  configPath: '',
  logsDir: '',
  autostartEnabled: false,
  busyEngine: false,
  busyService: false,
  viewMode: 'canvas',
  iconCache: {},
  childTreeByApp: {},
  networkAdapters: [],
  loadingAdapters: false,
  proxyHealth: {},
  testingProxyIds: {},
  testingAllProxies: false,
  dnsHealth: {},
  testingDnsIds: {},
  hotspotStatus: null,
  busyHotspot: false,
  stats: null,
  recentConnections: [],
  connectionsPaused: false,
  highlightedAppId: null,
  activeAppTimestamps: {},
  defaultActiveTimestamp: 0,
  loopGuardExes: {},
  banners: [],
  lastError: null,
  updateInfo: null,
  checkingUpdate: false,
  installingUpdate: false,
  updateProgress: null,
  updateError: null,
  updateBannerDismissed: false,

  async initialize() {
    connSlotMap.clear();
    connBaseSlot = 0;

    const boot = await api.getBootstrap();
    const config = normalizeConfig(boot.config);
    const lang = resolveEffectiveLanguage(config.settings.language);
    await i18n.changeLanguage(lang);
    applyDocumentLanguage(lang);
    applyDocumentTheme(config.settings.theme);

    const initialBanners: AppBanner[] = [];
    if (boot.recovery_notice === 'CONFIG_RECOVERED_FROM_BACKUP') {
      initialBanners.push({
        id: 'config-recovery',
        kind: 'warning',
        code: 'CONFIG_RECOVERED_FROM_BACKUP',
        message: boot.recovery_notice,
      });
    } else if (boot.recovery_notice === 'CONFIG_CORRUPT_RESET') {
      initialBanners.push({
        id: 'config-recovery',
        kind: 'error',
        code: 'CONFIG_CORRUPT_RESET',
        message: boot.recovery_notice,
      });
    }

    set({
      initialized: true,
      appVersion: boot.app_version ?? '0.1.0',
      config,
      status: boot.status,
      elevated: boot.elevated,
      serviceConnected: boot.service_connected ?? false,
      serviceMode: boot.service_mode ?? null,
      configPath: boot.config_path,
      logsDir: boot.logs_dir ?? '',
      autostartEnabled: boot.autostart_enabled ?? config.settings.autostart_with_windows ?? false,
      proxyHealth: boot.proxy_health ?? {},
      networkAdapters: boot.network_adapters ?? [],
      banners: initialBanners,
    });

    for (const app of config.apps) {
      get().ensureIcon(app.exe_path);
      for (const rule of app.child_rules ?? []) {
        get().ensureIcon(rule.exe_path);
      }
    }
    void get().refreshChildTree();
    void get().refreshHotspotStatus();

    const unsubscribe = await api.subscribeEvents({
      onEngineState: (status) => {
        set((s) => {
          let banners = s.banners;
          if (status.state === 'error') {
            const code = classifyEngineErrorCode('ENGINE_ERROR', status.message);
            const id = code === 'WATCHDOG_FIRED' ? 'watchdog' : 'engine-error';
            banners = pushUniqueBanner(banners, {
              id,
              kind: 'error',
              code,
              message: status.message,
            });
          } else if (status.state === 'running') {
            banners = banners.filter((b) => b.id !== 'engine-error' && b.id !== 'watchdog');
          }
          return { status, banners };
        });
      },
      onConnectionsBatch: (batch) => {
        if (batch.length === 0) return;
        const now = Date.now();
        set((s) => {
          let activeChanged = false;
          let nextActive = s.activeAppTimestamps;
          let nextDefaultActive = s.defaultActiveTimestamp;
          for (const ev of batch) {
            if (ev.app_id) {
              if (!activeChanged) {
                nextActive = { ...s.activeAppTimestamps };
                activeChanged = true;
              }
              nextActive[ev.app_id] = now;
            } else {
              nextDefaultActive = now;
            }
          }

          if (s.connectionsPaused) {
            if (activeChanged || nextDefaultActive !== s.defaultActiveTimestamp) {
              return {
                activeAppTimestamps: nextActive,
                defaultActiveTimestamp: nextDefaultActive,
              };
            }
            return {};
          }

          const nextConnections = applyConnectionsBatch(s.recentConnections, batch);
          return {
            recentConnections: nextConnections,
            activeAppTimestamps: nextActive,
            defaultActiveTimestamp: nextDefaultActive,
          };
        });
      },
      onStats: (stats) => {
        set({ stats });
      },
      onProxyHealth: ({ id, health }) => {
        set((s) => ({
          proxyHealth: { ...s.proxyHealth, [id]: health },
        }));
      },
      onHotspotStatus: (hotspotStatus) => {
        set({ hotspotStatus });
      },
      onWarning: (msg) => {
        const lower = msg.toLowerCase();
        set((s) => {
          let banners = s.banners;
          const loopGuardExes = { ...s.loopGuardExes };

          if (lower.includes('firewall')) {
            banners = pushUniqueBanner(banners, {
              id: 'firewall-suspect',
              kind: 'warning',
              code: 'FIREWALL_SUSPECTED',
              message: msg,
            });
          } else if (lower.includes('watchdog')) {
            banners = pushUniqueBanner(banners, {
              id: 'watchdog',
              kind: 'error',
              code: 'WATCHDOG_FIRED',
              message: msg,
            });
          } else if (lower.includes('loop guard')) {
            for (const app of s.config?.apps ?? []) {
              const norm = normalizeExeKey(app.exe_path);
              const file = norm.split('\\').pop() ?? norm;
              if (lower.includes(norm) || lower.includes(file)) {
                loopGuardExes[norm] = true;
              }
            }
            banners = pushUniqueBanner(banners, {
              id: `loop-guard-${msg}`,
              kind: 'warning',
              code: 'LOOP_GUARD',
              message: msg,
            });
          } else {
            banners = pushUniqueBanner(banners, {
              id: `warn-${msg.slice(0, 48)}`,
              kind: 'warning',
              message: msg,
            });
          }
          return { banners, loopGuardExes };
        });
      },
      onServiceStatus: ({ service_connected, service_mode }) => {
        set((s) => ({
          serviceConnected: service_connected,
          serviceMode: service_mode,
          status:
            !service_connected && !s.elevated ? { state: 'stopped' } : s.status,
          stats: !service_connected && !s.elevated ? null : s.stats,
        }));
      },
      onUpdateProgress: (progress) => {
        set({ updateProgress: progress });
      },
    });

    let updateTimer: number | null = null;
    if (config.settings.auto_check_updates !== false) {
      updateTimer = window.setTimeout(() => {
        void get().checkForUpdate(true);
      }, 2500);
    }

    return () => {
      if (updateTimer !== null) {
        window.clearTimeout(updateTimer);
      }
      unsubscribe();
    };
  },

  setViewMode: (viewMode) => set({ viewMode }),

  dismissBanner: (id) =>
    set((s) => ({
      banners: s.banners.filter((b) => b.id !== id),
    })),

  clearError: () => set({ lastError: null }),

  ensureIcon: (exePath) => {
    if (!exePath) return;
    const key = normalizeExeKey(exePath);
    const { iconCache } = get();
    if (key in iconCache || inflightIcons.has(key)) return;
    inflightIcons.add(key);
    void api
      .getIcon(exePath)
      .then((icon) => {
        set((s) => ({ iconCache: { ...s.iconCache, [key]: icon } }));
      })
      .catch(() => {
        set((s) => ({ iconCache: { ...s.iconCache, [key]: null } }));
      })
      .finally(() => {
        inflightIcons.delete(key);
      });
  },

  setConnectionsPaused: (connectionsPaused) => set({ connectionsPaused }),

  clearConnections: () => {
    connSlotMap.clear();
    connBaseSlot = 0;
    set({ recentConnections: [] });
  },

  highlightApp: (appId) => {
    if (highlightTimer !== null) {
      window.clearTimeout(highlightTimer);
      highlightTimer = null;
    }
    set({ highlightedAppId: appId });
    if (appId !== null) {
      highlightTimer = window.setTimeout(() => {
        highlightTimer = null;
        set((s) => (s.highlightedAppId === appId ? { highlightedAppId: null } : s));
      }, HIGHLIGHT_DURATION_MS);
    }
  },

  async startEngine() {
    set({ busyEngine: true, lastError: null });
    try {
      const status = await api.engineStart();
      set((s) => ({
        status,
        banners: s.banners.filter((b) => b.id !== 'engine-error' && b.id !== 'watchdog'),
      }));
      void get().refreshChildTree();
    } catch (err) {
      const parsed = extractError(err);
      const code = classifyEngineErrorCode(parsed.code, parsed.message);
      const id = code === 'WATCHDOG_FIRED' ? 'watchdog' : 'engine-error';
      set((s) => ({
        lastError: parsed,
        banners: pushUniqueBanner(s.banners, {
          id,
          kind: 'error',
          code,
          message: parsed.message,
        }),
      }));
    } finally {
      set({ busyEngine: false });
    }
  },

  async stopEngine() {
    set({ busyEngine: true, lastError: null });
    try {
      const status = await api.engineStop();
      set({ status, stats: null });
      void get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
    } finally {
      set({ busyEngine: false });
    }
  },

  async startPrivilegedService() {
    set({ busyService: true, lastError: null });
    try {
      const boot = await api.startPrivilegedService();
      set((s) => ({
        elevated: boot.elevated,
        serviceConnected: boot.service_connected ?? false,
        serviceMode: boot.service_mode ?? null,
        status: boot.status,
        proxyHealth: { ...s.proxyHealth, ...(boot.proxy_health ?? {}) },
        banners: s.banners.filter((b) => b.id !== 'service-error'),
      }));
      void get().refreshChildTree();
    } catch (err) {
      const parsed = extractError(err);
      set((s) => ({
        lastError: parsed,
        banners: pushUniqueBanner(s.banners, {
          id: 'service-error',
          kind: 'error',
          code: parsed.code,
          message: parsed.message,
        }),
      }));
    } finally {
      set({ busyService: false });
    }
  },

  async restartAsAdmin() {
    try {
      await api.restartAsAdmin();
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async ensureFirewallRule() {
    try {
      await api.ensureFirewallRule();
      set((s) => {
        const withoutFirewall = s.banners.filter((b) => b.id !== 'firewall-suspect');
        return {
          lastError: null,
          banners: pushUniqueBanner(withoutFirewall, {
            id: 'firewall-allowed',
            kind: 'success',
            code: 'FIREWALL_ALLOWED',
            message: '',
          }),
        };
      });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async addApps(entries) {
    try {
      const config = normalizeConfig(await api.addApps(entries));
      set({ config, lastError: null });
      for (const app of config.apps) {
        get().ensureIcon(app.exe_path);
      }
      void get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async removeApp(appId) {
    try {
      const config = normalizeConfig(await api.removeApp(appId));
      set((s) => {
        const nextTree = { ...s.childTreeByApp };
        delete nextTree[appId];
        return { config, childTreeByApp: nextTree, lastError: null };
      });
      void get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setAppTarget(appId, target) {
    const prev = get().config;
    if (prev) {
      set({
        config: {
          ...prev,
          apps: prev.apps.map((a) => (a.id === appId ? { ...a, target } : a)),
        },
      });
    }
    try {
      const config = normalizeConfig(await api.setAppTarget(appId, target));
      set({ config, lastError: null });
      void get().refreshChildTree();
    } catch (err) {
      set({ config: prev, lastError: extractError(err) });
    }
  },

  async setDefaultTarget(target) {
    const prev = get().config;
    if (prev) {
      set({
        config: {
          ...prev,
          settings: {
            ...prev.settings,
            default_target: target,
          },
        },
      });
    }
    try {
      const config = normalizeConfig(await api.setDefaultTarget(target));
      set({ config, lastError: null });
      void get().refreshChildTree();
    } catch (err) {
      set({ config: prev, lastError: extractError(err) });
    }
  },

  async setAppChildren(appId, includeChildren) {
    try {
      const config = normalizeConfig(await api.setAppChildren(appId, includeChildren));
      set({ config, lastError: null });
      void get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setAppPositions(positions) {
    if (positions.length === 0) return;
    try {
      const config = normalizeConfig(await api.setAppPositions(positions));
      set({ config });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async refreshChildTree() {
    try {
      const groups = await api.getAppChildrenTree();
      const next: Record<string, ChildProcessNode[]> = {};
      for (const group of groups) {
        next[group.app_id] = group.children;
        for (const child of group.children) {
          get().ensureIcon(child.exe_path);
        }
      }
      set({ childTreeByApp: next });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setChildRule(parentAppId, exePath, displayName, target) {
    try {
      const config = normalizeConfig(
        await api.setChildRule(parentAppId, exePath, displayName, target),
      );
      set({ config, lastError: null });
      get().ensureIcon(exePath);
      await get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async removeChildRule(parentAppId, ruleId) {
    try {
      const config = normalizeConfig(await api.removeChildRule(parentAppId, ruleId));
      set({ config, lastError: null });
      await get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async addProxy(input) {
    try {
      const config = normalizeConfig(await api.addProxy(input));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async updateProxy(id, input) {
    try {
      const config = normalizeConfig(await api.updateProxy(id, input));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async setProxyAdapter(proxyId, adapterId) {
    const prev = get().config;
    if (prev) {
      set({
        config: {
          ...prev,
          proxies: prev.proxies.map((p) =>
            p.id === proxyId
              ? { ...p, adapter_id: adapterId, ...(adapterId ? { upstream_proxy_id: null } : {}) }
              : p,
          ),
        },
      });
    }
    try {
      const config = normalizeConfig(await api.setProxyAdapter(proxyId, adapterId));
      set({ config, lastError: null });
    } catch (err) {
      set({ config: prev, lastError: extractError(err) });
    }
  },

  async setProxyUpstream(proxyId, upstreamProxyId) {
    const prev = get().config;
    if (prev) {
      set({
        config: {
          ...prev,
          proxies: prev.proxies.map((p) =>
            p.id === proxyId
              ? {
                  ...p,
                  upstream_proxy_id: upstreamProxyId,
                  ...(upstreamProxyId ? { adapter_id: null } : {}),
                }
              : p,
          ),
        },
      });
    }
    try {
      const config = normalizeConfig(await api.setProxyUpstream(proxyId, upstreamProxyId));
      set({ config, lastError: null });
    } catch (err) {
      set({ config: prev, lastError: extractError(err) });
    }
  },

  async addDnsServer(input) {
    try {
      const config = normalizeConfig(await api.addDnsServer(input));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async updateDnsServer(id, input) {
    try {
      const config = normalizeConfig(await api.updateDnsServer(id, input));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async deleteDnsServer(id) {
    try {
      const config = normalizeConfig(await api.deleteDnsServer(id));
      set((s) => {
        const nextHealth = { ...s.dnsHealth };
        delete nextHealth[id];
        return { config, dnsHealth: nextHealth, lastError: null };
      });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setDnsRouteVia(dnsId, routeVia) {
    try {
      const config = normalizeConfig(await api.setDnsRouteVia(dnsId, routeVia));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setDefaultDns(dnsId) {
    try {
      const config = normalizeConfig(await api.setDefaultDns(dnsId));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setProxyDns(proxyId, dnsId) {
    try {
      const config = normalizeConfig(await api.setProxyDns(proxyId, dnsId));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setAppDns(appId, dnsId) {
    try {
      const config = normalizeConfig(await api.setAppDns(appId, dnsId));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setAdapterDns(adapterId, dnsId) {
    try {
      const config = normalizeConfig(await api.setAdapterDns(adapterId, dnsId));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async testDnsServer(id) {
    set((s) => ({ testingDnsIds: { ...s.testingDnsIds, [id]: true } }));
    try {
      const health = await api.testDnsServer(id);
      set((s) => ({
        dnsHealth: { ...s.dnsHealth, [id]: health },
        lastError: null,
      }));
      return health;
    } catch (err) {
      set({ lastError: extractError(err) });
      return null;
    } finally {
      set((s) => {
        const next = { ...s.testingDnsIds };
        delete next[id];
        return { testingDnsIds: next };
      });
    }
  },

  async refreshHotspotStatus() {
    try {
      const hotspotStatus = await api.getHotspotStatus();
      set({ hotspotStatus });
    } catch {
      // Leave current state intact if status query fails transiently.
    }
  },

  async saveHotspotConfig(hsConfig, passphrase) {
    try {
      const config = normalizeConfig(await api.saveHotspotConfig(hsConfig, passphrase));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async setHotspotSourceAdapter(adapterId) {
    try {
      const config = normalizeConfig(await api.setHotspotSourceAdapter(adapterId));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setHotspotProxyTarget(target) {
    try {
      const config = normalizeConfig(await api.setHotspotProxyTarget(target));
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async startHotspot(hsConfig, passphrase) {
    set({ busyHotspot: true });
    try {
      const hotspotStatus = await api.startHotspot(hsConfig, passphrase);
      set((s) => ({
        hotspotStatus,
        config: s.config
          ? { ...s.config, hotspot: { ...hsConfig, enabled: true } }
          : s.config,
        lastError: null,
      }));
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    } finally {
      set({ busyHotspot: false });
    }
  },

  async stopHotspot() {
    set({ busyHotspot: true });
    try {
      const hotspotStatus = await api.stopHotspot();
      set((s) => ({
        hotspotStatus,
        config: s.config && s.config.hotspot
          ? { ...s.config, hotspot: { ...s.config.hotspot, enabled: false } }
          : s.config,
        lastError: null,
      }));
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    } finally {
      set({ busyHotspot: false });
    }
  },

  async refreshNetworkAdapters() {
    set({ loadingAdapters: true });
    try {
      const networkAdapters = await api.listNetworkAdapters();
      set({ networkAdapters });
    } catch {
      // Non-fatal: keep last known adapter list
    } finally {
      set({ loadingAdapters: false });
    }
  },

  async deleteProxy(id, mode) {
    try {
      const config = normalizeConfig(await api.deleteProxy(id, mode));
      set((s) => {
        const nextHealth = { ...s.proxyHealth };
        delete nextHealth[id];
        return { config, proxyHealth: nextHealth, lastError: null };
      });
      void get().refreshChildTree();
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async testProxy(id) {
    set((s) => ({ testingProxyIds: { ...s.testingProxyIds, [id]: true } }));
    try {
      const health = await api.testProxy(id);
      set((s) => ({
        proxyHealth: { ...s.proxyHealth, [id]: health },
      }));
      return health;
    } catch (err) {
      set({ lastError: extractError(err) });
      return null;
    } finally {
      set((s) => ({ testingProxyIds: { ...s.testingProxyIds, [id]: false } }));
    }
  },

  async testAllProxies() {
    const proxies = get().config?.proxies ?? [];
    if (proxies.length === 0) return {};

    const allTesting: Record<string, boolean> = {};
    for (const p of proxies) {
      allTesting[p.id] = true;
    }
    set((s) => ({
      testingAllProxies: true,
      testingProxyIds: { ...s.testingProxyIds, ...allTesting },
    }));

    try {
      const results = await api.testAllProxies();
      set((s) => ({
        proxyHealth: { ...s.proxyHealth, ...results },
        lastError: null,
      }));
      return results;
    } catch (err) {
      set({ lastError: extractError(err) });
      return null;
    } finally {
      set((s) => {
        const cleared = { ...s.testingProxyIds };
        for (const p of proxies) {
          cleared[p.id] = false;
        }
        return { testingAllProxies: false, testingProxyIds: cleared };
      });
    }
  },

  async updateSettings(partial) {
    const current = get().config;
    if (!current) return;
    const nextConfig: Config = {
      ...current,
      settings: {
        ...current.settings,
        ...partial,
      },
    };
    try {
      const saved = normalizeConfig(await api.saveConfig(nextConfig));
      set({ config: saved, lastError: null });
      if (partial.language !== undefined) {
        const lang = resolveEffectiveLanguage(saved.settings.language);
        await i18n.changeLanguage(lang);
        applyDocumentLanguage(lang);
      }
      if (partial.theme !== undefined) {
        applyDocumentTheme(saved.settings.theme);
      }
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async setAutostartEnabled(enabled) {
    try {
      const saved = normalizeConfig(await api.setAutostartEnabled(enabled));
      set({
        config: saved,
        autostartEnabled: enabled,
        lastError: null,
      });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async openLogsFolder() {
    try {
      await api.openLogsFolder();
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async exportConfigDialog() {
    try {
      return await api.exportConfigDialog();
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async importConfigDialog() {
    try {
      const imported = await api.importConfigDialog();
      if (!imported) return null;
      const normalized = normalizeConfig(imported);
      const lang = resolveEffectiveLanguage(normalized.settings.language);
      await i18n.changeLanguage(lang);
      applyDocumentLanguage(lang);
      applyDocumentTheme(normalized.settings.theme);

      const proxyIds = new Set(normalized.proxies.map((p) => p.id));
      let refreshedHealth: Record<string, ProxyHealth> | null = null;
      try {
        refreshedHealth = await api.getProxyHealthMap();
      } catch {
        refreshedHealth = null;
      }

      set((s) => {
        const nextHealth: Record<string, ProxyHealth> = {};
        const sourceHealth = refreshedHealth ?? s.proxyHealth;
        for (const [id, health] of Object.entries(sourceHealth)) {
          if (proxyIds.has(id)) {
            nextHealth[id] = health;
          }
        }
        return {
          config: normalized,
          proxyHealth: nextHealth,
          lastError: null,
        };
      });

      for (const app of normalized.apps) {
        get().ensureIcon(app.exe_path);
        for (const rule of app.child_rules ?? []) {
          get().ensureIcon(rule.exe_path);
        }
      }
      void get().refreshChildTree();
      return normalized;
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async checkForUpdate(silent = false) {
    if (get().checkingUpdate || get().installingUpdate) return get().updateInfo;
    set({
      checkingUpdate: true,
      ...(silent ? {} : { updateError: null }),
    });
    try {
      const info = await api.checkForUpdate();
      set((s) => ({
        updateInfo: info,
        checkingUpdate: false,
        updateError: null,
        updateBannerDismissed:
          info.available && info.latest_version !== s.updateInfo?.latest_version
            ? false
            : s.updateBannerDismissed,
      }));
      return info;
    } catch (err) {
      const extracted = extractError(err);
      set({
        checkingUpdate: false,
        ...(silent ? {} : { updateError: extracted }),
      });
      if (!silent) {
        throw err;
      }
      return null;
    }
  },

  async installUpdate() {
    const info = get().updateInfo;
    if (get().installingUpdate) return;
    set({
      installingUpdate: true,
      updateError: null,
      updateProgress: {
        phase: 'checking',
        version: info?.latest_version ?? null,
        downloaded_bytes: 0,
        total_bytes: null,
      },
    });
    try {
      await api.installUpdate(info?.latest_version ?? null);
    } catch (err) {
      set({
        installingUpdate: false,
        updateProgress: null,
        updateError: extractError(err),
      });
      throw err;
    }
  },

  dismissUpdateBanner: () => set({ updateBannerDismissed: true }),
}));

export function getNormalizedExeKey(exePath: string): string {
  return normalizeExeKey(exePath);
}
