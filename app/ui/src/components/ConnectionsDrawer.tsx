import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AppWindow,
  ArrowDown,
  ArrowUp,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Globe,
  Network,
  Pause,
  Play,
  Search,
  Server,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getNormalizedExeKey, useAppStore } from '../store/useAppStore';
import type {
  AppEntry,
  ConnEvent,
  ConnState,
  NetworkAdapterInfo,
  Proxy,
  Target,
} from '../types';
import { exeBasename, formatBytes, formatTimeHMS } from '../utils/format';

const ROW_HEIGHT = 34;
const HEADER_HEIGHT = 32;
const OVERSCAN = 8;
const DEFAULT_DRAWER_HEIGHT = 276;
const MIN_DRAWER_HEIGHT = 180;

const GRID_COLUMNS =
  'grid-cols-[76px_minmax(130px,1.25fr)_minmax(170px,1.8fr)_minmax(115px,1fr)_108px_148px]';

function getStateLabelKey(state: ConnState): string {
  switch (state) {
    case 'opened':
      return 'connections.stateOpening';
    case 'updated':
      return 'connections.stateActive';
    case 'closed':
      return 'connections.stateClosed';
    case 'blocked':
      return 'connections.stateBlocked';
    case 'failed':
      return 'connections.stateFailed';
  }
}

function StateCell({ state, error }: { state: ConnState; error: string | null }) {
  const { t } = useTranslation();
  const label = t(getStateLabelKey(state));
  const title = error ? `${label}: ${error}` : label;

  switch (state) {
    case 'opened':
      return (
        <span
          title={title}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400"
        >
          <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </span>
      );
    case 'updated':
      return (
        <span
          title={title}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400"
        >
          <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </span>
      );
    case 'closed':
      return (
        <span
          title={title}
          className="inline-flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400"
        >
          <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </span>
      );
    case 'blocked':
      return (
        <span
          title={title}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-rose-600 dark:text-rose-400"
        >
          <Ban className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </span>
      );
    case 'failed':
      return (
        <span
          title={title}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-amber-700 dark:text-amber-400"
        >
          <XCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="truncate">{label}</span>
        </span>
      );
  }
}

function ViaCell({
  target,
  proxyById,
  adapterById,
}: {
  target: Target;
  proxyById: Map<string, Proxy>;
  adapterById: Map<string, NetworkAdapterInfo>;
}) {
  const { t } = useTranslation();

  if (target.type === 'direct') {
    return (
      <span className="inline-flex min-w-0 items-center gap-1 text-[11px] text-slate-600 dark:text-slate-300">
        <Globe className="h-3 w-3 shrink-0 text-slate-400" aria-hidden="true" />
        <span className="truncate">{t('connections.viaDirect')}</span>
      </span>
    );
  }

  if (target.type === 'block') {
    return (
      <span className="inline-flex min-w-0 items-center gap-1 text-[11px] font-medium text-rose-600 dark:text-rose-400">
        <Ban className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span className="truncate">{t('connections.viaBlock')}</span>
      </span>
    );
  }

  if (target.type === 'adapter') {
    const adapter = adapterById.get(target.adapter_id);
    const label = adapter?.name ?? target.adapter_id;
    return (
      <span
        title={adapter ? `${adapter.name} (${adapter.description})` : target.adapter_id}
        className="inline-flex min-w-0 items-center gap-1 text-[11px] font-medium text-teal-700 dark:text-teal-300"
      >
        <Network className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span className="truncate">{label}</span>
      </span>
    );
  }

  const proxy = proxyById.get(target.proxy_id);
  const label = proxy ? proxy.name : t('connections.viaUnknownProxy');
  return (
    <span
      title={proxy ? `${proxy.name} (${proxy.kind.toUpperCase()} ${proxy.host}:${proxy.port})` : label}
      className="inline-flex min-w-0 items-center gap-1 text-[11px] font-medium text-indigo-700 dark:text-indigo-300"
    >
      <Server className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span className="truncate">{label}</span>
    </span>
  );
}

export function ConnectionsDrawer() {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const networkAdapters = useAppStore((s) => s.networkAdapters);
  const status = useAppStore((s) => s.status);
  const stats = useAppStore((s) => s.stats);
  const recentConnections = useAppStore((s) => s.recentConnections);
  const connectionsPaused = useAppStore((s) => s.connectionsPaused);
  const iconCache = useAppStore((s) => s.iconCache);
  const highlightedAppId = useAppStore((s) => s.highlightedAppId);
  const setConnectionsPaused = useAppStore((s) => s.setConnectionsPaused);
  const clearConnections = useAppStore((s) => s.clearConnections);
  const highlightApp = useAppStore((s) => s.highlightApp);
  const ensureIcon = useAppStore((s) => s.ensureIcon);

  const [expanded, setExpanded] = useState(false);
  const [drawerHeight, setDrawerHeight] = useState(DEFAULT_DRAWER_HEIGHT);
  const [filterText, setFilterText] = useState('');
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(200);

  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const dragStartYRef = useRef<number | null>(null);
  const dragStartHeightRef = useRef<number>(DEFAULT_DRAWER_HEIGHT);

  const { appById, appByExe, proxyById, adapterById } = useMemo(() => {
    const byId = new Map<string, AppEntry>();
    const byExe = new Map<string, AppEntry>();
    for (const app of config?.apps ?? []) {
      byId.set(app.id, app);
      byExe.set(getNormalizedExeKey(app.exe_path), app);
    }
    const pById = new Map<string, Proxy>();
    for (const proxy of config?.proxies ?? []) {
      pById.set(proxy.id, proxy);
    }
    const aById = new Map<string, NetworkAdapterInfo>();
    for (const adapter of networkAdapters) {
      aById.set(adapter.id, adapter);
    }
    return { appById: byId, appByExe: byExe, proxyById: pById, adapterById: aById };
  }, [config, networkAdapters]);

  const summary = useMemo(() => {
    if (stats) {
      return {
        activeFlows: stats.active_flows,
        bytesUp: stats.total_bytes_up,
        bytesDown: stats.total_bytes_down,
      };
    }
    let activeFlows = 0;
    let bytesUp = 0;
    let bytesDown = 0;
    for (const ev of recentConnections) {
      if (ev.state === 'opened' || ev.state === 'updated') {
        activeFlows += 1;
      }
      bytesUp += ev.bytes_up;
      bytesDown += ev.bytes_down;
    }
    return { activeFlows, bytesUp, bytesDown };
  }, [stats, recentConnections]);

  const normalizedQuery = filterText.trim().toLowerCase();

  // Compute filtered indices (newest-first) ONLY when expanded and a filter query is entered.
  const filteredIndices = useMemo<number[] | null>(() => {
    if (!expanded || !normalizedQuery) return null;

    const directLabel = t('connections.viaDirect').toLowerCase();
    const blockLabel = t('connections.viaBlock').toLowerCase();
    const stateLabels: Record<ConnState, string> = {
      opened: t('connections.stateOpening').toLowerCase(),
      updated: t('connections.stateActive').toLowerCase(),
      closed: t('connections.stateClosed').toLowerCase(),
      blocked: t('connections.stateBlocked').toLowerCase(),
      failed: t('connections.stateFailed').toLowerCase(),
    };

    const indices: number[] = [];
    for (let i = recentConnections.length - 1; i >= 0; i--) {
      const ev = recentConnections[i];
      const matchedApp =
        (ev.app_id ? appById.get(ev.app_id) : undefined) ??
        appByExe.get(getNormalizedExeKey(ev.exe));
      const appName = (matchedApp?.display_name ?? exeBasename(ev.exe)).toLowerCase();
      const viaText =
        ev.target.type === 'direct'
          ? `direct ${directLabel}`
          : ev.target.type === 'block'
            ? `block ${blockLabel}`
            : ev.target.type === 'adapter'
              ? (adapterById.get(ev.target.adapter_id)?.name ?? ev.target.adapter_id).toLowerCase()
              : (proxyById.get(ev.target.proxy_id)?.name ?? '').toLowerCase();

      if (
        appName.includes(normalizedQuery) ||
        ev.exe.toLowerCase().includes(normalizedQuery) ||
        (ev.domain !== null && ev.domain.toLowerCase().includes(normalizedQuery)) ||
        ev.dst.toLowerCase().includes(normalizedQuery) ||
        viaText.includes(normalizedQuery) ||
        ev.state.includes(normalizedQuery) ||
        (stateLabels[ev.state] ?? '').includes(normalizedQuery)
      ) {
        indices.push(i);
      }
    }
    return indices;
  }, [expanded, normalizedQuery, recentConnections, appById, appByExe, proxyById, adapterById, t]);

  const totalRows = filteredIndices ? filteredIndices.length : recentConnections.length;

  useEffect(() => {
    if (!expanded) return;
    const el = scrollContainerRef.current;
    if (!el) return;

    const updateHeight = () => {
      setViewportHeight(el.clientHeight || 200);
    };
    updateHeight();

    const observer = new ResizeObserver(updateHeight);
    observer.observe(el);
    return () => observer.disconnect();
  }, [expanded]);

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  const handleResizePointerDown = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      dragStartYRef.current = e.clientY;
      dragStartHeightRef.current = drawerHeight;

      const onPointerMove = (moveEvent: PointerEvent) => {
        if (dragStartYRef.current === null) return;
        const delta = dragStartYRef.current - moveEvent.clientY;
        const maxHeight = Math.max(240, Math.round(window.innerHeight * 0.65));
        const next = Math.min(maxHeight, Math.max(MIN_DRAWER_HEIGHT, dragStartHeightRef.current + delta));
        setDrawerHeight(next);
      };

      const onPointerUp = () => {
        dragStartYRef.current = null;
        window.removeEventListener('pointermove', onPointerMove);
        window.removeEventListener('pointerup', onPointerUp);
      };

      window.addEventListener('pointermove', onPointerMove);
      window.addEventListener('pointerup', onPointerUp);
    },
    [drawerHeight],
  );

  const effectiveScrollTop = Math.max(0, scrollTop - HEADER_HEIGHT);
  const startIdx = expanded ? Math.max(0, Math.floor(effectiveScrollTop / ROW_HEIGHT) - OVERSCAN) : 0;
  const visibleCount = expanded ? Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN * 2 : 0;
  const endIdx = expanded ? Math.min(totalRows, startIdx + visibleCount) : 0;

  const visibleEvents = useMemo<ConnEvent[]>(() => {
    if (!expanded || totalRows === 0) return [];
    const list: ConnEvent[] = [];
    const len = recentConnections.length;
    for (let vIdx = startIdx; vIdx < endIdx; vIdx++) {
      const sourceIdx = filteredIndices ? filteredIndices[vIdx] : len - 1 - vIdx;
      const ev = recentConnections[sourceIdx];
      if (ev) list.push(ev);
    }
    return list;
  }, [expanded, totalRows, startIdx, endIdx, filteredIndices, recentConnections]);

  useEffect(() => {
    if (!expanded || visibleEvents.length === 0) return;
    for (const ev of visibleEvents) {
      if (ev.exe) {
        ensureIcon(ev.exe);
      }
    }
  }, [expanded, visibleEvents, ensureIcon]);

  const handleRowActivate = useCallback(
    (ev: ConnEvent) => {
      const matchedApp =
        (ev.app_id ? appById.get(ev.app_id) : undefined) ??
        appByExe.get(getNormalizedExeKey(ev.exe));
      if (matchedApp) {
        highlightApp(matchedApp.id);
      }
    },
    [appById, appByExe, highlightApp],
  );

  const isRunning = status.state === 'running';

  return (
    <section
      aria-label={t('connections.title')}
      className="flex shrink-0 flex-col border-t border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
    >
      {/* Top vertical resize handle when expanded */}
      {expanded && (
        <div
          role="separator"
          aria-orientation="horizontal"
          aria-label={t('connections.resizeHandle')}
          onPointerDown={handleResizePointerDown}
          className="h-1 w-full cursor-row-resize bg-transparent transition hover:bg-blue-500/40"
        />
      )}

      {/* Sleek collapsed/expanded header bar */}
      <div className="flex h-10 shrink-0 items-center justify-between gap-3 px-4">
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          aria-controls="connections-drawer-panel"
          className="flex min-w-0 items-center gap-2 rounded-lg py-1 text-xs font-semibold text-slate-800 transition hover:text-blue-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-slate-100 dark:hover:text-blue-400"
        >
          {expanded ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
          ) : (
            <ChevronUp className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
          )}
          <span className="relative flex h-2 w-2 shrink-0 items-center justify-center" aria-hidden="true">
            {isRunning && !connectionsPaused && (
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
            )}
            <span
              className={`relative inline-flex h-2 w-2 rounded-full ${
                connectionsPaused
                  ? 'bg-amber-500'
                  : isRunning
                    ? 'bg-emerald-500'
                    : 'bg-slate-300 dark:bg-slate-600'
              }`}
            />
          </span>
          <span>{t('connections.title')}</span>
          <span
            dir="ltr"
            className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium tabular-nums text-slate-600 dark:bg-slate-800 dark:text-slate-300"
          >
            {filteredIndices
              ? `${filteredIndices.length} / ${recentConnections.length}`
              : recentConnections.length}
          </span>
          {connectionsPaused && (
            <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800 ring-1 ring-amber-300/70 dark:bg-amber-950/70 dark:text-amber-300 dark:ring-amber-800">
              <Pause className="h-2.5 w-2.5" aria-hidden="true" />
              <span>{t('connections.pausedBadge')}</span>
            </span>
          )}
        </button>

        {/* Live aggregated metrics */}
        <div className="flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="hidden items-center gap-1 sm:inline-flex">
            <Activity className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
            <span>{t('connections.activeFlows', { count: summary.activeFlows })}</span>
          </span>
          <span
            dir="ltr"
            className="inline-flex items-center gap-2 font-mono tabular-nums text-slate-600 dark:text-slate-300"
          >
            <span className="inline-flex items-center gap-0.5" title={t('connections.bytesUp')}>
              <ArrowUp className="h-3 w-3 text-blue-500" aria-hidden="true" />
              <span>{formatBytes(summary.bytesUp)}</span>
            </span>
            <span className="inline-flex items-center gap-0.5" title={t('connections.bytesDown')}>
              <ArrowDown className="h-3 w-3 text-emerald-500" aria-hidden="true" />
              <span>{formatBytes(summary.bytesDown)}</span>
            </span>
          </span>
        </div>
      </div>

      {/* Expanded drawer body */}
      {expanded && (
        <div
          id="connections-drawer-panel"
          style={{ height: drawerHeight }}
          className="flex flex-col border-t border-slate-200/80 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-950/60"
        >
          {/* Filter + Pause/Resume + Clear toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 bg-white/90 px-4 py-1.5 dark:border-slate-800 dark:bg-slate-900/90">
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400 ltr:left-2.5 rtl:right-2.5" />
                <input
                  type="text"
                  value={filterText}
                  onChange={(e) => {
                    setFilterText(e.target.value);
                    if (scrollContainerRef.current) {
                      scrollContainerRef.current.scrollTop = 0;
                      setScrollTop(0);
                    }
                  }}
                  placeholder={t('connections.filterPlaceholder')}
                  aria-label={t('connections.filterPlaceholder')}
                  className="w-64 rounded-lg border border-slate-200 bg-white py-1 text-xs text-slate-900 placeholder-slate-400 outline-none transition focus:border-blue-500 ltr:pl-8 ltr:pr-7 rtl:pl-7 rtl:pr-8 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
                {filterText && (
                  <button
                    type="button"
                    onClick={() => setFilterText('')}
                    aria-label={t('connections.clearFilter')}
                    className="absolute top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:text-slate-600 ltr:right-1.5 rtl:left-1.5 dark:hover:text-slate-200"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>

              <span className="hidden text-[11px] text-slate-400 lg:inline dark:text-slate-500">
                {t('connections.clickRowHint')}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setConnectionsPaused(!connectionsPaused)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                  connectionsPaused
                    ? 'border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300 dark:hover:bg-amber-950'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                {connectionsPaused ? (
                  <>
                    <Play className="h-3 w-3" aria-hidden="true" />
                    <span>{t('connections.resume')}</span>
                  </>
                ) : (
                  <>
                    <Pause className="h-3 w-3" aria-hidden="true" />
                    <span>{t('connections.pause')}</span>
                  </>
                )}
              </button>

              <button
                type="button"
                disabled={recentConnections.length === 0}
                onClick={() => {
                  clearConnections();
                  if (scrollContainerRef.current) {
                    scrollContainerRef.current.scrollTop = 0;
                    setScrollTop(0);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:bg-rose-50 hover:text-rose-700 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-rose-950/50 dark:hover:text-rose-300"
              >
                <Trash2 className="h-3 w-3" aria-hidden="true" />
                <span>{t('connections.clear')}</span>
              </button>
            </div>
          </div>

          {/* Virtualized scrollable table */}
          <div
            ref={scrollContainerRef}
            onScroll={handleScroll}
            className="relative flex-1 overflow-auto"
          >
            <div className="min-w-[740px]">
              {/* Sticky header row */}
              <div
                style={{ height: HEADER_HEIGHT }}
                role="row"
                className={`sticky top-0 z-10 grid ${GRID_COLUMNS} items-center gap-2 border-b border-slate-200 bg-slate-100/95 px-4 text-[11px] font-semibold text-slate-500 backdrop-blur dark:border-slate-800 dark:bg-slate-900/95 dark:text-slate-400`}
              >
                <div>{t('connections.colTime')}</div>
                <div>{t('connections.colApp')}</div>
                <div>{t('connections.colDestination')}</div>
                <div>{t('connections.colVia')}</div>
                <div>{t('connections.colState')}</div>
                <div className="text-end">{t('connections.colTraffic')}</div>
              </div>

              {totalRows === 0 ? (
                <div className="flex h-36 items-center justify-center px-6 text-center text-xs text-slate-500 dark:text-slate-400">
                  {recentConnections.length === 0
                    ? isRunning
                      ? t('connections.emptyRunning')
                      : t('connections.emptyStopped')
                    : t('connections.emptyFiltered')}
                </div>
              ) : (
                <div style={{ height: totalRows * ROW_HEIGHT, position: 'relative' }}>
                  <div style={{ transform: `translateY(${startIdx * ROW_HEIGHT}px)` }}>
                    {visibleEvents.map((ev) => {
                      const exeKey = getNormalizedExeKey(ev.exe);
                      const matchedApp =
                        (ev.app_id ? appById.get(ev.app_id) : undefined) ?? appByExe.get(exeKey);
                      const displayName = matchedApp?.display_name ?? exeBasename(ev.exe);
                      const icon = iconCache[exeKey];
                      const isHighlighted =
                        matchedApp !== undefined && highlightedAppId === matchedApp.id;
                      const destination = ev.domain && ev.domain.length > 0 ? ev.domain : ev.dst;
                      const destinationTooltip =
                        ev.domain && ev.domain.length > 0 ? `${ev.domain} (${ev.dst})` : ev.dst;

                      return (
                        <div
                          key={ev.id}
                          role="button"
                          tabIndex={0}
                          onClick={() => handleRowActivate(ev)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              handleRowActivate(ev);
                            }
                          }}
                          style={{ height: ROW_HEIGHT }}
                          className={`grid ${GRID_COLUMNS} items-center gap-2 border-b border-slate-100 px-4 text-xs transition focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500 dark:border-slate-800/70 ${
                            matchedApp ? 'cursor-pointer' : 'cursor-default'
                          } ${
                            isHighlighted
                              ? 'bg-blue-50/90 dark:bg-blue-950/50'
                              : 'hover:bg-slate-100/80 dark:hover:bg-slate-800/50'
                          }`}
                        >
                          {/* Time */}
                          <div
                            dir="ltr"
                            className="truncate font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400"
                          >
                            {formatTimeHMS(ev.ts)}
                          </div>

                          {/* App */}
                          <div
                            className="flex min-w-0 items-center gap-2"
                            title={`${ev.exe} (PID ${ev.pid})`}
                          >
                            <div className="flex h-5 w-5 shrink-0 items-center justify-center overflow-hidden rounded bg-slate-100 dark:bg-slate-800">
                              {icon ? (
                                <img src={icon} alt="" className="h-4 w-4 object-contain" />
                              ) : (
                                <AppWindow
                                  className="h-3.5 w-3.5 text-slate-400"
                                  aria-hidden="true"
                                />
                              )}
                            </div>
                            <span className="truncate font-medium text-slate-800 dark:text-slate-100">
                              {displayName}
                            </span>
                          </div>

                          {/* Destination */}
                          <div
                            dir="ltr"
                            title={destinationTooltip}
                            className="truncate font-mono text-[11px] text-slate-700 dark:text-slate-200"
                          >
                            {destination}
                          </div>

                          {/* Via */}
                          <div className="min-w-0">
                            <ViaCell
                              target={ev.target}
                              proxyById={proxyById}
                              adapterById={adapterById}
                            />
                          </div>

                          {/* State */}
                          <div className="min-w-0">
                            <StateCell state={ev.state} error={ev.error} />
                          </div>

                          {/* Traffic ↑ / ↓ */}
                          <div
                            dir="ltr"
                            className="flex items-center justify-end gap-2 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-300"
                          >
                            <span>↑{formatBytes(ev.bytes_up)}</span>
                            <span>↓{formatBytes(ev.bytes_down)}</span>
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
      )}
    </section>
  );
}
