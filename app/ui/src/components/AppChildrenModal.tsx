import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  AppWindow,
  CornerDownRight,
  FolderOpen,
  GitFork,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  X,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api/tauri';
import { getNormalizedExeKey, useAppStore } from '../store/useAppStore';
import type { AppEntry, ChildRule, Target } from '../types';
import { exeBasename, formatCommandError, formatTimeHMS } from '../utils/format';
import { Modal } from './Modal';
import { TargetSelect } from './TargetSelect';

interface MergedChildRow {
  rowKey: string;
  exePath: string;
  exeKey: string;
  displayName: string;
  parentExePath: string | null;
  depth: number | null;
  activePids: number[];
  isRunning: boolean;
  lastSeen: string | null;
  overrideRule: ChildRule | null;
  effectiveTarget: Target;
  hasGlobalRule: boolean;
}

interface AppChildrenPanelProps {
  app: AppEntry;
  variant?: 'modal' | 'inline';
}

export function AppChildrenPanel({ app, variant = 'modal' }: AppChildrenPanelProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const status = useAppStore((s) => s.status);
  const iconCache = useAppStore((s) => s.iconCache);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const childTreeByApp = useAppStore((s) => s.childTreeByApp);
  const setAppChildren = useAppStore((s) => s.setAppChildren);
  const setChildRule = useAppStore((s) => s.setChildRule);
  const removeChildRule = useAppStore((s) => s.removeChildRule);
  const refreshChildTree = useAppStore((s) => s.refreshChildTree);
  const ensureIcon = useAppStore((s) => s.ensureIcon);

  const [addOpen, setAddOpen] = useState(false);
  const [manualPath, setManualPath] = useState('');
  const [manualTarget, setManualTarget] = useState<Target>({ type: 'direct' });
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const proxies = config?.proxies ?? [];

  const mergedRows = useMemo<MergedChildRow[]>(() => {
    const savedRules = app.child_rules ?? [];
    const observedNodes = childTreeByApp[app.id] ?? [];
    const globalAppsByKey = new Map(
      (config?.apps ?? []).map((entry) => [getNormalizedExeKey(entry.exe_path), entry]),
    );

    const ruleById = new Map<string, ChildRule>();
    const ruleByKey = new Map<string, ChildRule>();
    for (const rule of savedRules) {
      ruleById.set(rule.id, rule);
      ruleByKey.set(getNormalizedExeKey(rule.exe_path), rule);
    }

    const matchedRuleIds = new Set<string>();
    const rows: MergedChildRow[] = [];

    for (const node of observedNodes) {
      const matchedRule =
        (node.override_rule_id ? ruleById.get(node.override_rule_id) : undefined) ??
        ruleByKey.get(node.exe_key) ??
        null;
      if (matchedRule) {
        matchedRuleIds.add(matchedRule.id);
      }

      const globalApp = globalAppsByKey.get(node.exe_key);
      const hasGlobalRule = node.has_global_rule || Boolean(globalApp);
      const effectiveTarget = hasGlobalRule
        ? (globalApp?.target ?? node.effective_target)
        : matchedRule
          ? matchedRule.target
          : node.effective_target;

      rows.push({
        rowKey: node.exe_key,
        exePath: node.exe_path,
        exeKey: node.exe_key,
        displayName:
          matchedRule?.display_name || node.display_name || exeBasename(node.exe_path),
        parentExePath: node.parent_exe_path,
        depth: node.depth,
        activePids: node.active_pids,
        isRunning: node.is_running,
        lastSeen: node.last_seen,
        overrideRule: matchedRule,
        effectiveTarget,
        hasGlobalRule,
      });
    }

    for (const rule of savedRules) {
      if (matchedRuleIds.has(rule.id)) continue;
      const exeKey = getNormalizedExeKey(rule.exe_path);
      const globalApp = globalAppsByKey.get(exeKey);
      const hasGlobalRule = Boolean(globalApp);
      rows.push({
        rowKey: `rule:${rule.id}`,
        exePath: rule.exe_path,
        exeKey,
        displayName: rule.display_name || exeBasename(rule.exe_path),
        parentExePath: null,
        depth: null,
        activePids: [],
        isRunning: false,
        lastSeen: null,
        overrideRule: rule,
        effectiveTarget: globalApp ? globalApp.target : rule.target,
        hasGlobalRule,
      });
    }

    rows.sort((a, b) => {
      const depthA = a.depth ?? Number.MAX_SAFE_INTEGER;
      const depthB = b.depth ?? Number.MAX_SAFE_INTEGER;
      if (depthA !== depthB) return depthA - depthB;
      const nameCmp = a.displayName.localeCompare(b.displayName);
      if (nameCmp !== 0) return nameCmp;
      return a.exeKey.localeCompare(b.exeKey);
    });

    return rows;
  }, [app.id, app.child_rules, childTreeByApp, config?.apps]);

  useEffect(() => {
    for (const row of mergedRows) {
      ensureIcon(row.exePath);
    }
  }, [mergedRows, ensureIcon]);

  useEffect(() => {
    setErrorMsg(null);
    setAddOpen(false);
    setManualPath('');
    setManualTarget({ type: 'direct' });
  }, [app.id]);

  const liveCount = useMemo(
    () => mergedRows.filter((row) => row.isRunning).length,
    [mergedRows],
  );
  const overrideCount = (app.child_rules ?? []).length;

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await refreshChildTree();
    } finally {
      setRefreshing(false);
    }
  };

  const handleRowTargetChange = async (row: MergedChildRow, target: Target) => {
    if (row.hasGlobalRule) return;
    setErrorMsg(null);
    setBusyKey(row.rowKey);
    try {
      await setChildRule(app.id, row.exePath, row.displayName, target);
    } catch (err) {
      setErrorMsg(formatCommandError(err, t));
    } finally {
      setBusyKey(null);
    }
  };

  const handleResetRule = async (row: MergedChildRow) => {
    if (!row.overrideRule) return;
    setErrorMsg(null);
    setBusyKey(row.rowKey);
    try {
      await removeChildRule(app.id, row.overrideRule.id);
    } catch (err) {
      setErrorMsg(formatCommandError(err, t));
    } finally {
      setBusyKey(null);
    }
  };

  const handlePickExecutable = async () => {
    setErrorMsg(null);
    try {
      const picked = await api.pickExecutable();
      if (picked) {
        setManualPath(picked);
      }
    } catch (err) {
      setErrorMsg(formatCommandError(err, t));
    }
  };

  const handleManualAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    const stripped = manualPath.trim().replace(/^"+|"+$/g, '').trim();
    if (!stripped) return;
    if (!stripped.toLowerCase().endsWith('.exe')) {
      setErrorMsg(t('errors.INVALID_EXE_EXTENSION'));
      return;
    }
    setErrorMsg(null);
    setBusyKey('manual-add');
    try {
      await setChildRule(app.id, stripped, null, manualTarget);
      setManualPath('');
      setManualTarget({ type: 'direct' });
      setAddOpen(false);
    } catch (err) {
      setErrorMsg(formatCommandError(err, t));
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
          <span className="font-semibold text-slate-800 dark:text-slate-100">
            {t('children.sectionTitle')}
          </span>
          <span className="rounded-full bg-slate-200/70 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
            {t('children.totalCount', { count: mergedRows.length })}
          </span>
          {liveCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              <span>{t('children.liveCountShort', { count: liveCount })}</span>
            </span>
          )}
          {overrideCount > 0 && (
            <span className="rounded-full bg-indigo-100 px-2 py-0.5 text-[11px] font-medium text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300">
              {t('children.overrideCountShort', { count: overrideCount })}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={refreshing}
            onClick={() => void handleRefresh()}
            title={t('actions.refresh')}
            aria-label={t('actions.refresh')}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3 w-3 ${refreshing ? 'animate-spin' : ''}`} />
            {variant === 'modal' && <span>{t('actions.refresh')}</span>}
          </button>

          <button
            type="button"
            onClick={() => {
              setAddOpen((prev) => !prev);
              setErrorMsg(null);
            }}
            className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-indigo-700"
          >
            <Plus className="h-3 w-3" />
            <span>{t('children.addManualBtn')}</span>
          </button>
        </div>
      </div>

      {/* Warning if include_children is disabled */}
      {!app.include_children && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>{t('children.includeChildrenOffWarning', { name: app.display_name })}</span>
          </div>
          <button
            type="button"
            onClick={() => void setAppChildren(app.id, true)}
            className="shrink-0 rounded-lg bg-amber-600 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-amber-700"
          >
            {t('children.enableInheritanceBtn')}
          </button>
        </div>
      )}

      {/* Inline error banner */}
      {errorMsg && (
        <div className="flex items-center justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
          <span>{errorMsg}</span>
          <button
            type="button"
            onClick={() => setErrorMsg(null)}
            aria-label={t('actions.dismiss')}
            className="rounded p-0.5 opacity-75 hover:opacity-100"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Manual "+ Add child override (.exe)" form */}
      {addOpen && (
        <form
          onSubmit={(e) => void handleManualAdd(e)}
          className="flex flex-wrap items-center gap-2 rounded-xl border border-indigo-200 bg-indigo-50/50 p-2.5 dark:border-indigo-900/70 dark:bg-indigo-950/30"
        >
          <input
            type="text"
            dir="ltr"
            autoFocus
            value={manualPath}
            onChange={(e) => setManualPath(e.target.value)}
            placeholder={t('children.manualPathPlaceholder')}
            className="min-w-[200px] flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder-slate-400 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />

          <button
            type="button"
            onClick={() => void handlePickExecutable()}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            <span>{t('actions.browseExe')}</span>
          </button>

          <TargetSelect
            ariaLabel={t('children.manualTargetLabel')}
            value={manualTarget}
            proxies={proxies}
            proxyHealth={proxyHealth}
            onChange={setManualTarget}
            className="w-48 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />

          <div className="flex items-center gap-1.5">
            <button
              type="submit"
              disabled={!manualPath.trim() || busyKey === 'manual-add'}
              className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-700 disabled:opacity-50"
            >
              {busyKey === 'manual-add' && <Loader2 className="h-3 w-3 animate-spin" />}
              <span>{t('actions.add')}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setAddOpen(false);
                setManualPath('');
                setErrorMsg(null);
              }}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {t('actions.cancel')}
            </button>
          </div>
        </form>
      )}

      {/* Child process list */}
      {mergedRows.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-1.5 rounded-xl border border-dashed border-slate-300 bg-white/70 px-4 py-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:bg-slate-900/40 dark:text-slate-400">
          <GitFork className="h-4 w-4 text-slate-400" />
          <p>{status.state === 'running' ? t('children.emptyRunning') : t('children.emptyStopped')}</p>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <table className="w-full border-collapse text-start text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/80 text-[11px] font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <th className="px-3 py-2 text-start">{t('children.colProcess')}</th>
                <th className="px-3 py-2 text-start">{t('children.colTarget')}</th>
                <th className="px-3 py-2 text-end">{t('children.colOverride')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {mergedRows.map((row) => {
                const icon = iconCache[row.exeKey];
                const isRowBusy = busyKey === row.rowKey;
                const indentPadding =
                  row.depth !== null && row.depth > 1
                    ? 'ps-7'
                    : 'ps-3';

                return (
                  <tr
                    key={row.rowKey}
                    className={`transition ${
                      row.overrideRule
                        ? 'bg-indigo-50/35 hover:bg-indigo-50/60 dark:bg-indigo-950/20 dark:hover:bg-indigo-950/35'
                        : 'hover:bg-slate-50/70 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <td className={`py-2.5 pe-3 ${indentPadding}`}>
                      <div className="flex items-center gap-2.5">
                        {row.depth !== null && row.depth > 1 && (
                          <CornerDownRight
                            className="h-3.5 w-3.5 shrink-0 text-slate-400 rtl:scale-x-[-1]"
                            aria-hidden="true"
                          />
                        )}
                        <div className="flex h-7 w-7 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-slate-100 dark:bg-slate-800">
                          {icon ? (
                            <img src={icon} alt="" className="h-4.5 w-4.5 object-contain" />
                          ) : (
                            <AppWindow className="h-3.5 w-3.5 text-slate-500" />
                          )}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate font-semibold text-slate-900 dark:text-slate-100">
                              {row.displayName}
                            </span>

                            {row.isRunning ? (
                              <span
                                title={t('children.pidsTooltip', {
                                  pids: row.activePids.join(', '),
                                })}
                                className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-950/80 dark:text-emerald-300"
                              >
                                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                                <span>
                                  {t('children.liveBadge', { count: row.activePids.length })}
                                </span>
                              </span>
                            ) : row.lastSeen ? (
                              <span
                                title={t('children.lastSeenTooltip', {
                                  time: formatTimeHMS(row.lastSeen),
                                })}
                                className="rounded-full bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-400"
                              >
                                {t('children.recentBadge')}
                              </span>
                            ) : (
                              <span className="rounded-full border border-slate-200 px-1.5 py-0.5 text-[10px] font-medium text-slate-500 dark:border-slate-700 dark:text-slate-400">
                                {t('children.savedOnlyBadge')}
                              </span>
                            )}

                            {row.depth !== null && row.depth >= 1 && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                                {row.parentExePath
                                  ? t('children.viaParentDepth', {
                                      parent: exeBasename(row.parentExePath),
                                      depth: row.depth,
                                    })
                                  : t('children.depthOnly', { depth: row.depth })}
                              </span>
                            )}

                            {row.overrideRule && (
                              <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                                {t('children.overriddenBadge')}
                              </span>
                            )}

                            {row.hasGlobalRule && (
                              <span
                                title={t('children.globalRuleTooltip')}
                                className="inline-flex items-center gap-1 rounded bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 ring-1 ring-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:ring-amber-900"
                              >
                                <AlertTriangle className="h-3 w-3" />
                                <span>{t('children.globalRuleBadge')}</span>
                              </span>
                            )}
                          </div>
                          <div
                            dir="ltr"
                            className="max-w-md truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                            title={row.exePath}
                          >
                            {row.exePath}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td className="w-52 px-3 py-2.5">
                      <TargetSelect
                        ariaLabel={`${row.displayName} ${t('children.colTarget')}`}
                        title={row.hasGlobalRule ? t('children.globalRuleTooltip') : undefined}
                        value={row.effectiveTarget}
                        proxies={proxies}
                        proxyHealth={proxyHealth}
                        disabled={isRowBusy || row.hasGlobalRule}
                        onChange={(next) => void handleRowTargetChange(row, next)}
                        className="w-48 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 outline-none focus:border-indigo-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                      />
                    </td>

                    <td className="w-32 px-3 py-2.5 text-end">
                      {row.overrideRule ? (
                        <button
                          type="button"
                          disabled={isRowBusy}
                          onClick={() => void handleResetRule(row)}
                          title={t('children.inheritParentTooltip')}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                        >
                          {isRowBusy ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <RotateCcw className="h-3 w-3" />
                          )}
                          <span>{t('children.inheritParent')}</span>
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-400 dark:text-slate-500">
                          {t('children.inheritedLabel')}
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

interface AppChildrenModalProps {
  app: AppEntry | null;
  onClose: () => void;
}

export function AppChildrenModal({ app, onClose }: AppChildrenModalProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const iconCache = useAppStore((s) => s.iconCache);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const setAppTarget = useAppStore((s) => s.setAppTarget);
  const setAppChildren = useAppStore((s) => s.setAppChildren);

  if (!app) return null;

  const proxies = config?.proxies ?? [];
  const parentIcon = iconCache[getNormalizedExeKey(app.exe_path)];

  return (
    <Modal
      open={Boolean(app)}
      onClose={onClose}
      title={t('children.modalTitle', { name: app.display_name })}
      maxWidthClass="max-w-3xl"
      footer={
        <button
          type="button"
          onClick={onClose}
          className="rounded-xl border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          {t('actions.close')}
        </button>
      }
    >
      <div className="space-y-4">
        {/* Parent summary & inheritance toggle */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-950/60">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-white ring-1 ring-slate-200/80 dark:bg-slate-800 dark:ring-slate-700">
              {parentIcon ? (
                <img src={parentIcon} alt="" className="h-5 w-5 object-contain" />
              ) : (
                <AppWindow className="h-4 w-4 text-slate-500" />
              )}
            </div>
            <div className="min-w-0">
              <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                {app.display_name}
              </div>
              <div
                dir="ltr"
                className="max-w-sm truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                title={app.exe_path}
              >
                {app.exe_path}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                checked={app.include_children}
                onChange={(e) => void setAppChildren(app.id, e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>{t('canvas.includeChildren')}</span>
            </label>

            <TargetSelect
              ariaLabel={`${app.display_name} ${t('list.colTarget')}`}
              value={app.target}
              proxies={proxies}
              proxyHealth={proxyHealth}
              onChange={(target) => void setAppTarget(app.id, target)}
              className="w-48 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        <AppChildrenPanel app={app} variant="modal" />
      </div>
    </Modal>
  );
}
