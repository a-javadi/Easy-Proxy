import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  AppWindow,
  Cable,
  ChevronDown,
  ChevronRight,
  Cpu,
  Globe2,
  Layers,
  Link2,
  ListTree,
  Loader2,
  Network,
  Pencil,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Shield,
  Square,
  Trash2,
  Wifi,
  Zap,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getNormalizedExeKey, useAppStore } from '../store/useAppStore';
import type { DnsServer, NetworkAdapterInfo, NetworkAdapterKind, Proxy } from '../types';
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
  onOpenAddDns: () => void;
  onEditDns: (dns: DnsServer) => void;
  onOpenHotspot: () => void;
}

function AdapterKindIcon({ kind, className }: { kind: NetworkAdapterKind; className?: string }) {
  switch (kind) {
    case 'wifi':
      return <Wifi className={className} />;
    case 'ethernet':
      return <Cable className={className} />;
    case 'tunnel':
      return <Shield className={className} />;
    case 'virtual':
      return <Cpu className={className} />;
    default:
      return <Network className={className} />;
  }
}

export function ListView({
  expandedAppIds,
  onToggleExpandApp,
  onOpenAddApps,
  onOpenAddProxy,
  onEditProxy,
  onDeleteProxy,
  onOpenAddDns,
  onEditDns,
  onOpenHotspot,
}: ListViewProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const iconCache = useAppStore((s) => s.iconCache);
  const childTreeByApp = useAppStore((s) => s.childTreeByApp);
  const networkAdapters = useAppStore((s) => s.networkAdapters);
  const loadingAdapters = useAppStore((s) => s.loadingAdapters);
  const loopGuardExes = useAppStore((s) => s.loopGuardExes);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const testingProxyIds = useAppStore((s) => s.testingProxyIds);
  const testingAllProxies = useAppStore((s) => s.testingAllProxies);
  const highlightedAppId = useAppStore((s) => s.highlightedAppId);
  const highlightApp = useAppStore((s) => s.highlightApp);
  const setAppTarget = useAppStore((s) => s.setAppTarget);
  const setDefaultTarget = useAppStore((s) => s.setDefaultTarget);
  const setProxyAdapter = useAppStore((s) => s.setProxyAdapter);
  const setProxyUpstream = useAppStore((s) => s.setProxyUpstream);
  const setDefaultDns = useAppStore((s) => s.setDefaultDns);
  const setProxyDns = useAppStore((s) => s.setProxyDns);
  const setAppDns = useAppStore((s) => s.setAppDns);
  const setAdapterDns = useAppStore((s) => s.setAdapterDns);
  const deleteDnsServer = useAppStore((s) => s.deleteDnsServer);
  const testDnsServer = useAppStore((s) => s.testDnsServer);
  const dnsHealth = useAppStore((s) => s.dnsHealth);
  const testingDnsIds = useAppStore((s) => s.testingDnsIds);
  const dnsServers = config?.dns_servers ?? [];
  const adapterDns = config?.adapter_dns ?? {};
  const hotspotStatus = useAppStore((s) => s.hotspotStatus);
  const busyHotspot = useAppStore((s) => s.busyHotspot);
  const setHotspotSourceAdapter = useAppStore((s) => s.setHotspotSourceAdapter);
  const startHotspot = useAppStore((s) => s.startHotspot);
  const stopHotspot = useAppStore((s) => s.stopHotspot);
  const refreshNetworkAdapters = useAppStore((s) => s.refreshNetworkAdapters);
  const setAppChildren = useAppStore((s) => s.setAppChildren);
  const removeApp = useAppStore((s) => s.removeApp);
  const testProxy = useAppStore((s) => s.testProxy);
  const testAllProxies = useAppStore((s) => s.testAllProxies);

  const [search, setSearch] = useState('');
  const [showOfflineAdapters, setShowOfflineAdapters] = useState(false);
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

  const proxies = useMemo(() => config?.proxies ?? [], [config?.proxies]);
  const defaultTarget = useMemo(
    () => config?.settings.default_target ?? ({ type: 'direct' } as const),
    [config?.settings.default_target],
  );

  const adapterSorted = useMemo(
    () =>
      [...networkAdapters].sort((a, b) => {
        if (a.is_up !== b.is_up) return a.is_up ? -1 : 1;
        return a.name.localeCompare(b.name);
      }),
    [networkAdapters],
  );

  const referencedAdapterIds = useMemo(() => {
    const ids = new Set<string>();
    for (const p of proxies) {
      if (p.adapter_id) ids.add(p.adapter_id);
    }
    if (defaultTarget.type === 'adapter') ids.add(defaultTarget.adapter_id);
    for (const app of config?.apps ?? []) {
      if (app.target.type === 'adapter') ids.add(app.target.adapter_id);
      for (const rule of app.child_rules ?? []) {
        if (rule.target.type === 'adapter') ids.add(rule.target.adapter_id);
      }
    }
    return ids;
  }, [proxies, defaultTarget, config?.apps]);

  const visibleAdapters = useMemo<NetworkAdapterInfo[]>(
    () =>
      adapterSorted.filter(
        (a) => showOfflineAdapters || a.is_up || referencedAdapterIds.has(a.id),
      ),
    [adapterSorted, showOfflineAdapters, referencedAdapterIds],
  );

  const adapterCounts = useMemo(() => {
    const counts: Record<string, { proxies: number; apps: number }> = {};
    const ensure = (id: string) => {
      if (!counts[id]) counts[id] = { proxies: 0, apps: 0 };
      return counts[id];
    };
    for (const p of proxies) {
      if (p.adapter_id) ensure(p.adapter_id).proxies += 1;
    }
    for (const app of config?.apps ?? []) {
      if (app.target.type === 'adapter') ensure(app.target.adapter_id).apps += 1;
    }
    return counts;
  }, [proxies, config?.apps]);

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

            <div className="flex flex-wrap items-center gap-2">
              <TargetSelect
                ariaLabel={t('list.defaultRuleTitle')}
                value={defaultTarget}
                proxies={proxies}
                proxyHealth={proxyHealth}
                onChange={(target) => void setDefaultTarget(target)}
                className="w-60 rounded-xl border border-indigo-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 outline-none focus:border-indigo-500 dark:border-indigo-800 dark:bg-slate-950 dark:text-slate-100"
              />
              {dnsServers.length > 0 && (
                <select
                  aria-label={t('dns.defaultLabel')}
                  value={config?.settings.default_dns_id ?? ''}
                  onChange={(e) => void setDefaultDns(e.target.value || null)}
                  className="w-44 rounded-xl border border-cyan-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 outline-none focus:border-cyan-500 dark:border-cyan-900 dark:bg-slate-950 dark:text-slate-100"
                >
                  <option value="">{t('dns.systemDns')}</option>
                  {dnsServers.map((d) => (
                    <option key={d.id} value={d.id}>
                      {t('dns.dnsPrefix')} {d.name}
                    </option>
                  ))}
                </select>
              )}
            </div>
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
                            {dnsServers.length > 0 && (
                              <select
                                aria-label={t('dns.sectionTitle')}
                                title={t('dns.appTooltip')}
                                value={app.dns_server_id ?? ''}
                                onChange={(e) => void setAppDns(app.id, e.target.value || null)}
                                className="mt-1.5 w-56 rounded-xl border border-cyan-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 outline-none focus:border-cyan-500 dark:border-cyan-900 dark:bg-slate-950 dark:text-slate-100"
                              >
                                <option value="">{t('dns.systemDns')}</option>
                                {dnsServers.map((d) => (
                                  <option key={d.id} value={d.id}>
                                    {t('dns.dnsPrefix')} {d.name}
                                  </option>
                                ))}
                              </select>
                            )}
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

                      <div className="space-y-1.5 border-t border-slate-200/70 pt-2 dark:border-slate-800">
                        <label className="flex min-w-0 items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                          <Link2 className="h-3.5 w-3.5 shrink-0 text-indigo-600 dark:text-indigo-400" />
                          <select
                            aria-label={t('proxyDialog.upstreamLabel')}
                            value={proxy.upstream_proxy_id ?? ''}
                            onChange={(e) =>
                              void setProxyUpstream(proxy.id, e.target.value || null)
                            }
                            className="w-full min-w-0 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-800 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                          >
                            <option value="">{t('proxyDialog.upstreamNone')}</option>
                            {proxies
                              .filter((cand) => {
                                if (cand.id === proxy.id) return false;
                                const byId = new Map(proxies.map((x) => [x.id, x]));
                                let cur: string | null | undefined = cand.upstream_proxy_id;
                                const seen = new Set<string>([cand.id]);
                                while (cur) {
                                  if (cur === proxy.id || seen.has(cur)) return false;
                                  seen.add(cur);
                                  cur = byId.get(cur)?.upstream_proxy_id;
                                }
                                return true;
                              })
                              .map((cand) => (
                                <option key={cand.id} value={cand.id}>
                                  {t('proxyDialog.viaProxyPrefix')} {cand.name}
                                </option>
                              ))}
                          </select>
                        </label>
                        <div className="flex items-center justify-between gap-2">
                          <label className="flex min-w-0 flex-1 items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                            <Network className="h-3.5 w-3.5 shrink-0 text-teal-600 dark:text-teal-400" />
                            <select
                              aria-label={t('proxyDialog.adapterLabel')}
                              value={proxy.upstream_proxy_id ? '' : (proxy.adapter_id ?? '')}
                              disabled={Boolean(proxy.upstream_proxy_id)}
                              onChange={(e) =>
                                void setProxyAdapter(proxy.id, e.target.value || null)
                              }
                              className="w-full min-w-0 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-800 outline-none focus:border-teal-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                            >
                            <option value="">{t('adapters.defaultRoute')}</option>
                            {adapterSorted.map((adapter) => {
                              const ip = adapter.ipv4_addrs[0] ?? adapter.ipv6_addrs[0];
                              return (
                                <option key={adapter.id} value={adapter.id}>
                                  {adapter.name}
                                  {!adapter.is_up ? ` (${t('adapters.offline')})` : ''}
                                  {ip ? ` · ${ip}` : ''}
                                </option>
                              );
                            })}
                            {proxy.adapter_id &&
                              !networkAdapters.some((a) => a.id === proxy.adapter_id) && (
                                <option value={proxy.adapter_id}>
                                  {t('adapters.missingAdapterOption', { id: proxy.adapter_id })}
                                </option>
                              )}
                          </select>
                        </label>
                      </div>
                      {dnsServers.length > 0 && (
                        <label className="flex min-w-0 items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                          <Globe2 className="h-3.5 w-3.5 shrink-0 text-cyan-600 dark:text-cyan-400" />
                          <select
                            aria-label={t('dns.sectionTitle')}
                            value={proxy.dns_server_id ?? ''}
                            onChange={(e) => void setProxyDns(proxy.id, e.target.value || null)}
                            className="w-full min-w-0 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-800 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                          >
                            <option value="">{t('dns.systemDns')}</option>
                            {dnsServers.map((d) => (
                              <option key={d.id} value={d.id}>
                                {t('dns.dnsPrefix')} {d.name}
                              </option>
                            ))}
                          </select>
                        </label>
                      )}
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

          {/* System Network Adapters section */}
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  {t('adapters.sectionTitle')} ({visibleAdapters.length}/{networkAdapters.length})
                </div>
                <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  {t('adapters.sectionSubtitle')}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={showOfflineAdapters}
                    onChange={(e) => setShowOfflineAdapters(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-300 text-teal-600"
                  />
                  <span>{t('adapters.showOffline')}</span>
                </label>
                <button
                  type="button"
                  disabled={loadingAdapters}
                  onClick={() => void refreshNetworkAdapters()}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <RefreshCw className={`h-3 w-3 ${loadingAdapters ? 'animate-spin' : ''}`} />
                  <span>{t('adapters.refresh')}</span>
                </button>
              </div>
            </div>

            {visibleAdapters.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-200 px-4 py-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                {t('adapters.noneDetected')}
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {visibleAdapters.map((adapter) => {
                  const counts = adapterCounts[adapter.id] ?? { proxies: 0, apps: 0 };
                  const primaryIp = adapter.ipv4_addrs[0] ?? adapter.ipv6_addrs[0] ?? '—';
                  const isDefault =
                    defaultTarget.type === 'adapter' && defaultTarget.adapter_id === adapter.id;
                  return (
                    <div
                      key={adapter.id}
                      className={`flex flex-col justify-between gap-2 rounded-xl border px-3 py-2.5 ${
                        adapter.is_up
                          ? 'border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-950/60'
                          : 'border-amber-200/70 bg-amber-50/30 opacity-80 dark:border-amber-900/50 dark:bg-amber-950/15'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <div
                            className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${
                              adapter.is_up
                                ? 'bg-teal-50 text-teal-600 dark:bg-teal-950/60 dark:text-teal-400'
                                : 'bg-slate-100 text-slate-400 dark:bg-slate-800 dark:text-slate-500'
                            }`}
                          >
                            <AdapterKindIcon kind={adapter.kind} className="h-3.5 w-3.5" />
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                                {adapter.name}
                              </span>
                              {isDefault && (
                                <span className="shrink-0 rounded-full bg-teal-100 px-1.5 py-0.5 text-[10px] font-semibold text-teal-700 dark:bg-teal-950 dark:text-teal-300">
                                  {t('canvas.defaultBadge')}
                                </span>
                              )}
                            </div>
                            <div
                              className="truncate text-[11px] text-slate-500 dark:text-slate-400"
                              title={adapter.description}
                            >
                              {adapter.description || t(`adapters.kind.${adapter.kind}`)}
                            </div>
                          </div>
                        </div>
                        <span
                          className={`inline-flex shrink-0 items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                            adapter.is_up
                              ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                              : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              adapter.is_up ? 'bg-emerald-500' : 'bg-slate-400'
                            }`}
                          />
                          {adapter.is_up ? t('adapters.online') : t('adapters.offline')}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/70 pt-2 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
                        <span dir="ltr" className="font-mono">
                          {primaryIp}
                          {adapter.gateways[0] ? ` · gw ${adapter.gateways[0]}` : ''}
                        </span>
                        {(counts.proxies > 0 || counts.apps > 0) && (
                          <span className="rounded-full bg-teal-50 px-2 py-0.5 text-[10px] font-medium text-teal-700 dark:bg-teal-950/60 dark:text-teal-300">
                            {t('adapters.boundSummary', {
                              proxies: counts.proxies,
                              apps: counts.apps,
                            })}
                          </span>
                        )}
                      </div>
                      {dnsServers.length > 0 && (
                        <label className="flex min-w-0 items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                          <Globe2 className="h-3.5 w-3.5 shrink-0 text-cyan-600 dark:text-cyan-400" />
                          <select
                            aria-label={t('dns.sectionTitle')}
                            value={adapterDns[adapter.id] ?? ''}
                            onChange={(e) =>
                              void setAdapterDns(adapter.id, e.target.value || null)
                            }
                            className="w-full min-w-0 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-800 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                          >
                            <option value="">{t('dns.systemDns')}</option>
                            {dnsServers.map((d) => (
                              <option key={d.id} value={d.id}>
                                {t('dns.dnsPrefix')} {d.name}
                              </option>
                            ))}
                          </select>
                        </label>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* DNS Servers Management Card */}
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-200">
                  <Globe2 className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                  <span>
                    {t('dns.sectionTitle')} ({dnsServers.length})
                  </span>
                </h2>
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  {t('dns.sectionDesc')}
                </p>
              </div>
              <button
                type="button"
                onClick={onOpenAddDns}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-700"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t('actions.addDns')}</span>
              </button>
            </div>

            {dnsServers.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-200 px-4 py-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                {t('dns.empty')}
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {dnsServers.map((dns) => {
                  const dh = dnsHealth[dns.id];
                  const isTesting = Boolean(testingDnsIds[dns.id]);
                  const rv = dns.route_via;
                  const routeLabel =
                    rv.type === 'direct'
                      ? t('canvas.directTitle')
                      : rv.type === 'block'
                        ? t('canvas.blockTitle')
                        : rv.type === 'proxy'
                          ? (proxies.find((p) => p.id === rv.proxy_id)?.name ?? 'Proxy')
                          : (networkAdapters.find((a) => a.id === rv.adapter_id)?.name ??
                              rv.adapter_id);
                  return (
                    <div
                      key={dns.id}
                      className="flex flex-col justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-2.5 dark:border-slate-800 dark:bg-slate-950/60"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                              {dns.name}
                            </span>
                            <span className="rounded-full bg-cyan-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-700 dark:bg-cyan-950/60 dark:text-cyan-300">
                              {dns.kind}
                            </span>
                          </div>
                          <div
                            dir="ltr"
                            className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                          >
                            {dns.endpoint}
                            {dns.port ? `:${dns.port}` : ''}
                          </div>
                        </div>
                        <div className="flex items-center gap-0.5">
                          <button
                            type="button"
                            onClick={() => onEditDns(dns)}
                            title={t('actions.edit')}
                            className="rounded-lg p-1 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void deleteDnsServer(dns.id)}
                            title={t('actions.delete')}
                            className="rounded-lg p-1 text-slate-400 hover:bg-rose-50 hover:text-rose-600 dark:hover:bg-rose-950/60 dark:hover:text-rose-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                      <div className="flex items-center justify-between gap-2 border-t border-slate-200/70 pt-2 text-[11px] dark:border-slate-800">
                        <span className="truncate text-slate-500 dark:text-slate-400">
                          → {routeLabel}
                        </span>
                        <div className="flex items-center gap-1.5">
                          {dh && (
                            <span
                              title={dh.error ?? dh.resolved_ip ?? undefined}
                              className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                                dh.ok
                                  ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                                  : 'bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300'
                              }`}
                            >
                              {dh.ok ? `${dh.latency_ms ?? 0}ms` : 'ERR'}
                            </span>
                          )}
                          <button
                            type="button"
                            disabled={isTesting}
                            onClick={() => void testDnsServer(dns.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                          >
                            {isTesting ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Zap className="h-3 w-3" />
                            )}
                            <span>{t('actions.test')}</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Mobile Hotspot (Internet Sharing) */}
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex min-w-0 items-center gap-3">
                <div
                  className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${
                    hotspotStatus?.active
                      ? 'bg-emerald-50 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-300'
                      : 'bg-violet-50 text-violet-600 dark:bg-violet-950/60 dark:text-violet-300'
                  }`}
                >
                  <Radio className="h-4.5 w-4.5" />
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {t('hotspot.sectionTitle')}
                    </h3>
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                        hotspotStatus?.active
                          ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                          : hotspotStatus && !hotspotStatus.supported
                            ? 'bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300'
                            : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          hotspotStatus?.active ? 'bg-emerald-500' : 'bg-slate-400'
                        }`}
                      />
                      {hotspotStatus?.active
                        ? t('hotspot.statusActive')
                        : hotspotStatus && !hotspotStatus.supported
                          ? t('hotspot.statusUnsupported')
                          : t('hotspot.statusStopped')}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    {hotspotStatus?.active
                      ? t('hotspot.activeSummary', {
                          count: hotspotStatus.client_count,
                          subnet: hotspotStatus.subnet_cidr ?? '192.168.137.0/24',
                        })
                      : hotspotStatus?.error ?? t('hotspot.sectionDesc')}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label={t('hotspot.sourceAdapterLabel')}
                  value={config?.hotspot?.source_adapter_id ?? ''}
                  onChange={(e) => void setHotspotSourceAdapter(e.target.value || null)}
                  className="rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                >
                  <option value="">{t('hotspot.sourceAdapterAuto')}</option>
                  {networkAdapters.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={onOpenHotspot}
                  className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  {t('hotspot.configureBtn')}
                </button>
                <button
                  type="button"
                  disabled={busyHotspot}
                  onClick={() => {
                    if (hotspotStatus?.active) {
                      void stopHotspot();
                    } else {
                      const hs = config?.hotspot ?? {
                        enabled: true,
                        band: 'auto' as const,
                        proxy_target: { type: 'direct' as const },
                        client_udp_policy: 'block' as const,
                      };
                      void startHotspot(hs, null).catch(() => {});
                    }
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold text-white transition disabled:opacity-50 ${
                    hotspotStatus?.active
                      ? 'bg-rose-600 hover:bg-rose-700'
                      : 'bg-violet-600 hover:bg-violet-700'
                  }`}
                >
                  {busyHotspot ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : hotspotStatus?.active ? (
                    <Square className="h-3.5 w-3.5 fill-current" />
                  ) : (
                    <Play className="h-3.5 w-3.5 fill-current" />
                  )}
                  <span>{hotspotStatus?.active ? t('actions.stop') : t('actions.start')}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
