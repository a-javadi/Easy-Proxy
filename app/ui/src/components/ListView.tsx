import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  AppWindow,
  ChevronDown,
  ChevronRight,
  Layers,
  ListTree,
  Loader2,
  Plus,
  Search,
  Trash2,
  Zap,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getNormalizedExeKey, useAppStore } from '../store/useAppStore';
import type { Proxy } from '../types';
import { AppChildrenPanel } from './AppChildrenModal';
import { ProxyHealthBadge } from './ProxyHealthBadge';
import { TargetSelect } from './TargetSelect';

interface ListViewProps {
  expandedAppIds: Record<string, boolean>;
  onToggleExpandApp: (appId: string) => void;
  onOpenAddApps: () => void;
  onOpenAddProxy: () => void;
  onEditProxy: (proxy: Proxy) => void;
  onDeleteProxy: (proxy: Proxy) => void;
}

export function ListView({
  expandedAppIds,
  onToggleExpandApp,
  onOpenAddApps,
  onOpenAddProxy,
  onEditProxy,
  onDeleteProxy,
}: ListViewProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const iconCache = useAppStore((s) => s.iconCache);
  const childTreeByApp = useAppStore((s) => s.childTreeByApp);
  const loopGuardExes = useAppStore((s) => s.loopGuardExes);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const testingProxyIds = useAppStore((s) => s.testingProxyIds);
  const testingAllProxies = useAppStore((s) => s.testingAllProxies);
  const highlightedAppId = useAppStore((s) => s.highlightedAppId);
  const highlightApp = useAppStore((s) => s.highlightApp);
  const setAppTarget = useAppStore((s) => s.setAppTarget);
  const setDefaultTarget = useAppStore((s) => s.setDefaultTarget);
  const setAppChildren = useAppStore((s) => s.setAppChildren);
  const removeApp = useAppStore((s) => s.removeApp);
  const testProxy = useAppStore((s) => s.testProxy);
  const testAllProxies = useAppStore((s) => s.testAllProxies);

  const [search, setSearch] = useState('');
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());

  const filteredApps = useMemo(() => {
    const apps = config?.apps ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return apps;
    return apps.filter(
      (a) =>
        a.display_name.toLowerCase().includes(q) || a.exe_path.toLowerCase().includes(q),
    );
  }, [config?.apps, search]);

  useEffect(() => {
    if (!highlightedAppId || !config) return;
    const exists = config.apps.some((a) => a.id === highlightedAppId);
    if (!exists) return;

    const isVisible = filteredApps.some((a) => a.id === highlightedAppId);
    if (!isVisible) {
      setSearch('');
    }

    const frameId = window.requestAnimationFrame(() => {
      const row = rowRefs.current.get(highlightedAppId);
      row?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });

    return () => window.cancelAnimationFrame(frameId);
  }, [highlightedAppId, config, filteredApps]);

  const proxies = config?.proxies ?? [];
  const defaultTarget = config?.settings.default_target ?? { type: 'direct' as const };

  return (
    <div
      className="flex flex-1 flex-col overflow-hidden bg-slate-50 dark:bg-slate-950"
      onClick={() => {
        if (highlightedAppId) highlightApp(null);
      }}
    >
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-white px-4 py-2.5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onOpenAddApps}
            className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t('actions.addApps')}</span>
          </button>
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400 ltr:left-2.5 rtl:right-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('canvas.searchApps')}
              className="w-56 rounded-xl border border-slate-200 bg-white py-1.5 text-xs text-slate-900 placeholder-slate-400 outline-none focus:border-blue-500 ltr:pl-8 ltr:pr-2.5 rtl:pl-2.5 rtl:pr-8 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={testingAllProxies || proxies.length === 0}
            onClick={() => void testAllProxies()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {testingAllProxies ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-600 dark:text-blue-400" />
            ) : (
              <Zap className="h-3.5 w-3.5" />
            )}
            <span>{testingAllProxies ? t('actions.testingAll') : t('actions.testAll')}</span>
          </button>

          <button
            type="button"
            onClick={onOpenAddProxy}
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-700"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t('actions.addProxy')}</span>
          </button>
        </div>
      </div>

      {/* Main scrollable content */}
      <div className="flex-1 overflow-y-auto p-4">
        <div className="mx-auto max-w-5xl space-y-6">
          {/* Global default fallback rule */}
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-indigo-200/90 bg-gradient-to-r from-indigo-50/70 via-white to-white px-4 py-3.5 shadow-sm dark:border-indigo-900/70 dark:from-indigo-950/35 dark:via-slate-900 dark:to-slate-900">
            <div className="flex min-w-0 items-center gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-indigo-100 text-indigo-700 ring-1 ring-indigo-200/80 dark:bg-indigo-950 dark:text-indigo-300 dark:ring-indigo-800">
                <Layers className="h-4.5 w-4.5" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {t('list.defaultRuleTitle')}
                  </span>
                  <span className="rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                    {t('canvas.defaultBadge')}
                  </span>
                </div>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {t('list.defaultRuleDesc')}
                </p>
              </div>
            </div>

            <TargetSelect
              ariaLabel={t('list.defaultRuleTitle')}
              value={defaultTarget}
              proxies={proxies}
              proxyHealth={proxyHealth}
              onChange={(target) => void setDefaultTarget(target)}
              className="w-60 rounded-xl border border-indigo-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 outline-none focus:border-indigo-500 dark:border-indigo-800 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          {/* Rules table */}
          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
            {filteredApps.length === 0 ? (
              <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
                {t('list.empty')}
              </div>
            ) : (
              <table className="w-full border-collapse text-start text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
                    <th className="px-4 py-3 text-start">{t('list.colApp')}</th>
                    <th className="px-4 py-3 text-start">{t('list.colTarget')}</th>
                    <th className="px-4 py-3 text-start">{t('list.colChildren')}</th>
                    <th className="px-4 py-3 text-end">{t('list.colActions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {filteredApps.map((app) => {
                    const key = getNormalizedExeKey(app.exe_path);
                    const icon = iconCache[key];
                    const loopGuarded = Boolean(loopGuardExes[key]);
                    const isHighlighted = highlightedAppId === app.id;
                    const childNodes = childTreeByApp[app.id] ?? [];
                    const overrideCount = (app.child_rules ?? []).length;
                    const liveChildCount = childNodes.filter((c) => c.is_running).length;
                    const observedChildCount = childNodes.length;
                    const isExpanded = Boolean(expandedAppIds[app.id]);

                    return (
                      <Fragment key={app.id}>
                        <tr
                          ref={(el) => {
                            if (el) {
                              rowRefs.current.set(app.id, el);
                            } else {
                              rowRefs.current.delete(app.id);
                            }
                          }}
                          className={`transition ${
                            isHighlighted
                              ? 'bg-blue-50/90 ring-2 ring-inset ring-blue-500 dark:bg-blue-950/50 dark:ring-blue-400'
                              : 'hover:bg-slate-50/60 dark:hover:bg-slate-800/40'
                          }`}
                        >
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-3">
                              <div className="flex h-8 w-8 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-slate-100 dark:bg-slate-800">
                                {icon ? (
                                  <img src={icon} alt="" className="h-5 w-5 object-contain" />
                                ) : (
                                  <AppWindow className="h-4 w-4 text-slate-500" />
                                )}
                              </div>
                              <div className="min-w-0">
                                <div className="flex items-center gap-2 font-medium text-slate-900 dark:text-slate-100">
                                  <span className="truncate">{app.display_name}</span>
                                  {loopGuarded && (
                                    <span
                                      title={t('canvas.loopGuardTooltip')}
                                      className="inline-flex items-center gap-1 rounded bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 ring-1 ring-amber-200 dark:bg-amber-950/60 dark:text-amber-300"
                                    >
                                      <AlertTriangle className="h-3 w-3" />
                                      <span>{t('canvas.loopGuardBadge')}</span>
                                    </span>
                                  )}
                                </div>
                                <div
                                  dir="ltr"
                                  className="max-w-md truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                                  title={app.exe_path}
                                >
                                  {app.exe_path}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <TargetSelect
                              ariaLabel={`${app.display_name} ${t('list.colTarget')}`}
                              value={app.target}
                              proxies={proxies}
                              proxyHealth={proxyHealth}
                              onChange={(target) => void setAppTarget(app.id, target)}
                              className="w-56 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 outline-none focus:border-blue-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                            />
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-2">
                              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={app.include_children}
                                  onChange={(e) => void setAppChildren(app.id, e.target.checked)}
                                  className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                                />
                                <span>{t('canvas.childrenShort')}</span>
                              </label>

                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onToggleExpandApp(app.id);
                                }}
                                aria-expanded={isExpanded}
                                title={t('children.toggleTreeTooltip')}
                                className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition ${
                                  isExpanded
                                    ? 'border-indigo-300 bg-indigo-50 text-indigo-700 dark:border-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300'
                                    : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
                                }`}
                              >
                                {isExpanded ? (
                                  <ChevronDown className="h-3.5 w-3.5" />
                                ) : (
                                  <ChevronRight className="h-3.5 w-3.5 rtl:rotate-180" />
                                )}
                                <ListTree className="h-3 w-3" />
                                {overrideCount > 0 && (
                                  <span className="rounded-full bg-indigo-100 px-1.5 py-0 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-900/80 dark:text-indigo-200">
                                    {t('children.overrideCountShort', { count: overrideCount })}
                                  </span>
                                )}
                                {liveChildCount > 0 && (
                                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-1.5 py-0 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-900/80 dark:text-emerald-200">
                                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                                    <span>
                                      {t('children.liveCountShort', { count: liveChildCount })}
                                    </span>
                                  </span>
                                )}
                                {overrideCount === 0 &&
                                  liveChildCount === 0 &&
                                  observedChildCount > 0 && (
                                    <span className="rounded-full bg-slate-100 px-1.5 py-0 text-[10px] font-medium text-slate-600 dark:bg-slate-700 dark:text-slate-300">
                                      {observedChildCount}
                                    </span>
                                  )}
                              </button>
                            </div>
                          </td>
                          <td className="px-4 py-3 text-end">
                            <button
                              type="button"
                              onClick={() => void removeApp(app.id)}
                              aria-label={t('actions.delete')}
                              className="rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-50 hover:text-rose-600 dark:hover:bg-rose-950/60 dark:hover:text-rose-400"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          </td>
                        </tr>

                        {isExpanded && (
                          <tr className="bg-slate-50/75 dark:bg-slate-950/60">
                            <td colSpan={4} className="py-3 pe-4 ps-12">
                              <AppChildrenPanel app={app} variant="inline" />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {/* Configured Proxies summary strip in List View */}
          {proxies.length > 0 && (
            <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <div className="mb-3 flex items-center justify-between gap-2">
                <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  {t('canvas.proxiesColumn')} ({proxies.length})
                </div>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {proxies.map((proxy) => {
                  const health = proxyHealth[proxy.id];
                  const testing = Boolean(testingProxyIds[proxy.id]);
                  return (
                    <div
                      key={proxy.id}
                      className="flex flex-col justify-between gap-2.5 rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-2.5 dark:border-slate-800 dark:bg-slate-950/60"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                              {proxy.name}
                            </span>
                            {defaultTarget.type === 'proxy' && defaultTarget.proxy_id === proxy.id && (
                              <span className="shrink-0 rounded-full bg-indigo-100 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                                {t('canvas.defaultBadge')}
                              </span>
                            )}
                          </div>
                          <div dir="ltr" className="truncate font-mono text-[11px] text-slate-500">
                            {proxy.kind.toUpperCase()} · {proxy.host}:{proxy.port}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-0.5">
                          <button
                            type="button"
                            onClick={() => onEditProxy(proxy)}
                            className="rounded-lg px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-slate-800"
                          >
                            {t('actions.edit')}
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteProxy(proxy)}
                            className="rounded-lg px-2 py-1 text-[11px] font-medium text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/60"
                          >
                            {t('actions.delete')}
                          </button>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 border-t border-slate-200/70 pt-2 dark:border-slate-800">
                        <ProxyHealthBadge health={health} testing={testing} />
                        <button
                          type="button"
                          disabled={testing}
                          onClick={() => void testProxy(proxy.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                        >
                          <Zap className="h-3 w-3" />
                          <span>{t('actions.test')}</span>
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
