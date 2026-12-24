import {
  Activity,
  AlertCircle,
  GitBranch,
  Globe,
  Layers,
  List,
  Loader2,
  Moon,
  Play,
  Settings as SettingsIcon,
  ShieldCheck,
  Square,
  Sun,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { resolveEffectiveLanguage } from '../i18n';
import { useAppStore } from '../store/useAppStore';

interface TopBarProps {
  onOpenSettings: () => void;
  onRequestStop: () => void;
}

export function TopBar({ onOpenSettings, onRequestStop }: TopBarProps) {
  const { t, i18n } = useTranslation();
  const status = useAppStore((s) => s.status);
  const elevated = useAppStore((s) => s.elevated);
  const serviceConnected = useAppStore((s) => s.serviceConnected);
  const serviceMode = useAppStore((s) => s.serviceMode);
  const busyEngine = useAppStore((s) => s.busyEngine);
  const canControlEngine = elevated || serviceConnected;
  const viewMode = useAppStore((s) => s.viewMode);
  const setViewMode = useAppStore((s) => s.setViewMode);
  const stats = useAppStore((s) => s.stats);
  const config = useAppStore((s) => s.config);
  const appVersion = useAppStore((s) => s.appVersion);
  const networkAdapters = useAppStore((s) => s.networkAdapters);
  const startEngine = useAppStore((s) => s.startEngine);
  const updateSettings = useAppStore((s) => s.updateSettings);

  const isRunning = status.state === 'running';
  const isStarting = status.state === 'starting';
  const isError = status.state === 'error';

  const effectiveLang = resolveEffectiveLanguage(config?.settings.language ?? i18n.language);
  const defaultTarget = config?.settings.default_target ?? { type: 'direct' as const };
  const defaultProxy =
    defaultTarget.type === 'proxy'
      ? config?.proxies.find((p) => p.id === defaultTarget.proxy_id)
      : undefined;
  const defaultAdapter =
    defaultTarget.type === 'adapter'
      ? networkAdapters.find((a) => a.id === defaultTarget.adapter_id)
      : undefined;
  const defaultLabel =
    defaultTarget.type === 'direct'
      ? t('connections.viaDirect')
      : defaultTarget.type === 'block'
        ? t('connections.viaBlock')
        : defaultTarget.type === 'adapter'
          ? (defaultAdapter?.name ?? defaultTarget.adapter_id)
          : (defaultProxy?.name ?? t('connections.viaUnknownProxy'));
  const isDark =
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark');

  const toggleLanguage = () => {
    const next = effectiveLang === 'fa' ? 'en' : 'fa';
    void updateSettings({ language: next });
  };

  const toggleTheme = () => {
    void updateSettings({ theme: isDark ? 'light' : 'dark' });
  };

  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-slate-200 bg-white px-4 dark:border-slate-800 dark:bg-slate-900">
      {/* Brand + Status */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-teal-500 text-white shadow-sm">
            <GitBranch className="h-4 w-4" />
          </div>
          <div className="leading-tight">
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {t('app.name')}
              </span>
              <button
                type="button"
                dir="ltr"
                onClick={onOpenSettings}
                title={t('updates.sectionTitle')}
                className="rounded-md bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600 transition hover:bg-slate-200 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 dark:hover:text-slate-100"
              >
                v{appVersion}
              </button>
            </div>
            <div className="hidden text-[11px] text-slate-500 sm:block dark:text-slate-400">
              {t('app.subtitle')}
            </div>
          </div>
        </div>

        <div className="h-5 w-px bg-slate-200 dark:bg-slate-800" />

        {/* Status pill (icon + label, never color-only) */}
        <div
          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ${
            isRunning
              ? 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:ring-emerald-900'
              : isStarting
                ? 'bg-amber-50 text-amber-700 ring-1 ring-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:ring-amber-900'
                : isError
                  ? 'bg-rose-50 text-rose-700 ring-1 ring-rose-200 dark:bg-rose-950/60 dark:text-rose-300 dark:ring-rose-900'
                  : 'bg-slate-100 text-slate-600 ring-1 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700'
          }`}
        >
          {isRunning ? (
            <Activity className="h-3.5 w-3.5" />
          ) : isStarting ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : isError ? (
            <AlertCircle className="h-3.5 w-3.5" />
          ) : (
            <span className="h-2 w-2 rounded-full bg-slate-400" />
          )}
          <span>{t(`status.${status.state}`)}</span>
          {isRunning && stats && stats.active_flows > 0 && (
            <span className="text-[11px] opacity-80">
              · {t('canvas.activeFlows', { count: stats.active_flows })}
            </span>
          )}
        </div>

        {/* Service-mode indicator badge */}
        {serviceConnected && (
          <div
            title={
              serviceMode === 'helper'
                ? t('status.helperModeTooltip')
                : t('status.serviceModeTooltip')
            }
            className="hidden items-center gap-1 rounded-full bg-sky-50 px-2.5 py-1 text-[11px] font-medium text-sky-700 ring-1 ring-sky-200 sm:inline-flex dark:bg-sky-950/60 dark:text-sky-300 dark:ring-sky-900"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>
              {serviceMode === 'helper'
                ? t('status.helperMode')
                : t('status.serviceMode')}
            </span>
          </div>
        )}

        {/* Default fallback mode badge */}
        <button
          type="button"
          onClick={onOpenSettings}
          title={t('settings.defaultTargetHint')}
          className={`hidden items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition md:inline-flex ${
            defaultTarget.type === 'proxy'
              ? 'bg-indigo-50 text-indigo-700 ring-1 ring-indigo-200 hover:bg-indigo-100 dark:bg-indigo-950/60 dark:text-indigo-300 dark:ring-indigo-900 dark:hover:bg-indigo-900/60'
              : defaultTarget.type === 'adapter'
                ? 'bg-teal-50 text-teal-700 ring-1 ring-teal-200 hover:bg-teal-100 dark:bg-teal-950/60 dark:text-teal-300 dark:ring-teal-900 dark:hover:bg-teal-900/60'
                : defaultTarget.type === 'block'
                  ? 'bg-rose-50 text-rose-700 ring-1 ring-rose-200 hover:bg-rose-100 dark:bg-rose-950/60 dark:text-rose-300 dark:ring-rose-900 dark:hover:bg-rose-900/60'
                  : 'bg-slate-100 text-slate-600 ring-1 ring-slate-200 hover:bg-slate-200/70 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700 dark:hover:bg-slate-700'
          }`}
        >
          <Layers className="h-3.5 w-3.5" />
          <span className="max-w-[160px] truncate">
            {t('canvas.defaultSummaryPrefix')} {defaultLabel}
          </span>
        </button>
      </div>

      {/* Center: Start / Stop + View Toggle */}
      <div className="flex items-center gap-2.5">
        {isRunning ? (
          <button
            type="button"
            disabled={busyEngine}
            onClick={onRequestStop}
            className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-rose-700 disabled:opacity-50"
          >
            {busyEngine ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Square className="h-3.5 w-3.5 fill-current" />
            )}
            <span>{t('actions.stop')}</span>
          </button>
        ) : (
          <button
            type="button"
            disabled={busyEngine || !canControlEngine}
            onClick={() => void startEngine()}
            title={!canControlEngine ? t('banners.serviceDisconnectedTitle') : undefined}
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busyEngine || isStarting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 fill-current" />
            )}
            <span>{t('actions.start')}</span>
          </button>
        )}

        {/* Canvas / List toggle */}
        <div
          className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-0.5 dark:border-slate-800 dark:bg-slate-950"
          role="tablist"
          aria-label={t('actions.viewMode')}
        >
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === 'canvas'}
            onClick={() => setViewMode('canvas')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
              viewMode === 'canvas'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>{t('actions.canvasView')}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === 'list'}
            onClick={() => setViewMode('list')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
              viewMode === 'list'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <List className="h-3.5 w-3.5" />
            <span>{t('actions.listView')}</span>
          </button>
        </div>
      </div>

      {/* Right utility controls */}
      <div className="flex items-center gap-1">
        <button
          type="button"
          onClick={toggleLanguage}
          title={t('settings.language')}
          className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          <Globe className="h-3.5 w-3.5" />
          <span>{effectiveLang === 'fa' ? 'EN' : 'فا'}</span>
        </button>

        <button
          type="button"
          onClick={toggleTheme}
          title={t('settings.theme')}
          aria-label={t('settings.theme')}
          className="rounded-lg p-2 text-slate-600 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        <button
          type="button"
          onClick={onOpenSettings}
          title={t('actions.settings')}
          aria-label={t('actions.settings')}
          className="rounded-lg p-2 text-slate-600 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          <SettingsIcon className="h-4 w-4" />
        </button>
      </div>
    </header>
  );
}
