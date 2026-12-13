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
  type Config,
  type ConnEvent,
  type DeleteProxyMode,
  type EngineStatus,
  type ProxyHealth,
  type ProxyInput,
  type Settings,
  type StatsSnapshot,
  type Target,
} from '../types';

export type BannerKind = 'error' | 'warning' | 'info';

export interface AppBanner {
  id: string;
  kind: BannerKind;
  code?: string;
  message: string;
}

export type ViewMode = 'canvas' | 'list';

interface AppStore {
  initialized: boolean;
  config: Config | null;
  status: EngineStatus;
  elevated: boolean;
  configPath: string;
  busyEngine: boolean;
  viewMode: ViewMode;
  iconCache: Record<string, string | null>;
  proxyHealth: Record<string, ProxyHealth>;
  testingProxyIds: Record<string, boolean>;
  stats: StatsSnapshot | null;
  recentConnections: ConnEvent[];
  activeAppTimestamps: Record<string, number>;
  loopGuardExes: Record<string, boolean>;
  banners: AppBanner[];
  lastError: { code: string; message: string } | null;

  initialize: () => Promise<() => void>;
  setViewMode: (mode: ViewMode) => void;
  dismissBanner: (id: string) => void;
  clearError: () => void;
  ensureIcon: (exePath: string) => void;

  startEngine: () => Promise<void>;
  stopEngine: () => Promise<void>;
  restartAsAdmin: () => Promise<void>;

  addApps: (entries: AddAppInput[]) => Promise<void>;
  removeApp: (appId: string) => Promise<void>;
  setAppTarget: (appId: string, target: Target) => Promise<void>;
  setAppChildren: (appId: string, includeChildren: boolean) => Promise<void>;
  setAppPositions: (positions: AppPositionUpdate[]) => Promise<void>;

  addProxy: (input: ProxyInput) => Promise<void>;
  updateProxy: (id: string, input: ProxyInput) => Promise<void>;
  deleteProxy: (id: string, mode: DeleteProxyMode) => Promise<void>;
  testProxy: (id: string) => Promise<ProxyHealth | null>;

  updateSettings: (partial: Partial<Settings>) => Promise<void>;
}

const inflightIcons = new Set<string>();

function normalizeKey(exePath: string): string {
  return exePath.replace(/\//g, '\\').toLowerCase();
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

export const useAppStore = create<AppStore>((set, get) => ({
  initialized: false,
  config: null,
  status: { state: 'stopped' },
  elevated: true,
  configPath: '',
  busyEngine: false,
  viewMode: 'canvas',
  iconCache: {},
  proxyHealth: {},
  testingProxyIds: {},
  stats: null,
  recentConnections: [],
  activeAppTimestamps: {},
  loopGuardExes: {},
  banners: [],
  lastError: null,

  async initialize() {
    const boot = await api.getBootstrap();
    const lang = resolveEffectiveLanguage(boot.config.settings.language);
    await i18n.changeLanguage(lang);
    applyDocumentLanguage(lang);
    applyDocumentTheme(boot.config.settings.theme);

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
      config: boot.config,
      status: boot.status,
      elevated: boot.elevated,
      configPath: boot.config_path,
      banners: initialBanners,
    });

    for (const app of boot.config.apps) {
      get().ensureIcon(app.exe_path);
    }

    const unsubscribe = await api.subscribeEvents({
      onEngineState: (status) => {
        set((s) => {
          let banners = s.banners;
          if (status.state === 'error') {
            banners = pushUniqueBanner(banners, {
              id: 'engine-error',
              kind: 'error',
              code: status.message.toLowerCase().includes('windivert')
                ? 'DRIVER_LOAD_FAILED'
                : 'ENGINE_ERROR',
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
          const nextActive = { ...s.activeAppTimestamps };
          for (const ev of batch) {
            if (ev.app_id) {
              nextActive[ev.app_id] = now;
            }
          }
          const combined = [...batch.slice().reverse(), ...s.recentConnections].slice(0, 200);
          return {
            recentConnections: combined,
            activeAppTimestamps: nextActive,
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
            // Flag any configured app whose exe path appears in the warning message.
            for (const app of s.config?.apps ?? []) {
              const norm = normalizeKey(app.exe_path);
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
    });

    return unsubscribe;
  },

  setViewMode: (viewMode) => set({ viewMode }),

  dismissBanner: (id) =>
    set((s) => ({
      banners: s.banners.filter((b) => b.id !== id),
    })),

  clearError: () => set({ lastError: null }),

  ensureIcon: (exePath) => {
    const key = normalizeKey(exePath);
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

  async startEngine() {
    set({ busyEngine: true, lastError: null });
    try {
      const status = await api.engineStart();
      set((s) => ({
        status,
        banners: s.banners.filter((b) => b.id !== 'engine-error' && b.id !== 'watchdog'),
      }));
    } catch (err) {
      const parsed = extractError(err);
      set((s) => ({
        lastError: parsed,
        banners: pushUniqueBanner(s.banners, {
          id: 'engine-error',
          kind: 'error',
          code: parsed.code,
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
    } catch (err) {
      set({ lastError: extractError(err) });
    } finally {
      set({ busyEngine: false });
    }
  },

  async restartAsAdmin() {
    try {
      await api.restartAsAdmin();
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async addApps(entries) {
    try {
      const config = await api.addApps(entries);
      set({ config, lastError: null });
      for (const app of config.apps) {
        get().ensureIcon(app.exe_path);
      }
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async removeApp(appId) {
    try {
      const config = await api.removeApp(appId);
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setAppTarget(appId, target) {
    // Optimistic update for snappy edge dragging on the canvas.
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
      const config = await api.setAppTarget(appId, target);
      set({ config, lastError: null });
    } catch (err) {
      set({ config: prev, lastError: extractError(err) });
    }
  },

  async setAppChildren(appId, includeChildren) {
    try {
      const config = await api.setAppChildren(appId, includeChildren);
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async setAppPositions(positions) {
    if (positions.length === 0) return;
    try {
      const config = await api.setAppPositions(positions);
      set({ config });
    } catch (err) {
      set({ lastError: extractError(err) });
    }
  },

  async addProxy(input) {
    try {
      const config = await api.addProxy(input);
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async updateProxy(id, input) {
    try {
      const config = await api.updateProxy(id, input);
      set({ config, lastError: null });
    } catch (err) {
      set({ lastError: extractError(err) });
      throw err;
    }
  },

  async deleteProxy(id, mode) {
    try {
      const config = await api.deleteProxy(id, mode);
      set((s) => {
        const nextHealth = { ...s.proxyHealth };
        delete nextHealth[id];
        return { config, proxyHealth: nextHealth, lastError: null };
      });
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
      const saved = await api.saveConfig(nextConfig);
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
}));

export function getNormalizedExeKey(exePath: string): string {
  return normalizeKey(exePath);
}
