import { useCallback, useEffect, useMemo, useState } from 'react';
import { AppWindow, Check, FolderOpen, Loader2, RefreshCw, Search, Upload } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api/tauri';
import { getNormalizedExeKey, useAppStore } from '../store/useAppStore';
import type { ProcessEntry } from '../types';
import { Modal } from './Modal';

interface AddAppsDialogProps {
  open: boolean;
  onClose: () => void;
}

export function AddAppsDialog({ open, onClose }: AddAppsDialogProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const iconCache = useAppStore((s) => s.iconCache);
  const ensureIcon = useAppStore((s) => s.ensureIcon);
  const addApps = useAppStore((s) => s.addApps);

  const [processes, setProcesses] = useState<ProcessEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [includeSystem, setIncludeSystem] = useState(false);
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Record<string, ProcessEntry>>({});
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const existingKeys = useMemo(() => {
    const set = new Set<string>();
    for (const app of config?.apps ?? []) {
      set.add(getNormalizedExeKey(app.exe_path));
    }
    return set;
  }, [config?.apps]);

  const loadProcesses = useCallback(
    async (withSystem: boolean) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const list = await api.listProcesses(withSystem);
        setProcesses(list);
        for (const proc of list.slice(0, 40)) {
          ensureIcon(proc.exe_path);
        }
      } catch (err) {
        setErrorMsg(String(err));
      } finally {
        setLoading(false);
      }
    },
    [ensureIcon],
  );

  useEffect(() => {
    if (!open) return;
    setSelected({});
    setSearch('');
    setErrorMsg(null);
    void loadProcesses(includeSystem);
  }, [open, includeSystem, loadProcesses]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? processes.filter(
          (p) =>
            p.display_name.toLowerCase().includes(q) || p.exe_path.toLowerCase().includes(q),
        )
      : processes;
    for (const proc of list.slice(0, 24)) {
      ensureIcon(proc.exe_path);
    }
    return list;
  }, [processes, search, ensureIcon]);

  const toggleSelect = (proc: ProcessEntry) => {
    const key = getNormalizedExeKey(proc.exe_path);
    if (existingKeys.has(key)) return;
    setSelected((prev) => {
      const next = { ...prev };
      if (key in next) {
        delete next[key];
      } else {
        next[key] = proc;
      }
      return next;
    });
  };

  const handleBrowse = async () => {
    setErrorMsg(null);
    try {
      const picked = await api.pickExecutable();
      if (!picked) return;
      setSubmitting(true);
      await addApps([{ exe_path: picked }]);
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : t('errors.INVALID_EXE_EXTENSION'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    setErrorMsg(null);
    const paths: string[] = [];
    for (const file of Array.from(e.dataTransfer.files)) {
      // In WebView2/Tauri, File may expose `path`; otherwise check name.
      const maybePath = (file as File & { path?: string }).path;
      if (maybePath && maybePath.toLowerCase().endsWith('.exe')) {
        paths.push(maybePath);
      }
    }
    if (paths.length === 0) {
      setErrorMsg(t('errors.INVALID_EXE_EXTENSION'));
      return;
    }
    setSubmitting(true);
    try {
      await addApps(paths.map((exe_path) => ({ exe_path })));
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const selectedEntries = Object.values(selected);

  const handleConfirm = async () => {
    if (selectedEntries.length === 0) return;
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await addApps(
        selectedEntries.map((p) => ({
          exe_path: p.exe_path,
          display_name: p.display_name,
        })),
      );
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('addApps.title')}
      maxWidthClass="max-w-xl"
      footer={
        <>
          <div className="me-auto text-xs text-slate-500 dark:text-slate-400">
            {selectedEntries.length > 0 &&
              t('addApps.selectedCount', { count: selectedEntries.length })}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {t('actions.cancel')}
          </button>
          <button
            type="button"
            disabled={selectedEntries.length === 0 || submitting}
            onClick={() => void handleConfirm()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-blue-700 disabled:opacity-50"
          >
            {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            <span>{t('actions.add')}</span>
          </button>
        </>
      }
    >
      <div className="space-y-3">
        {/* Search + Browse + Refresh */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400 ltr:left-3 rtl:right-3" />
            <input
              type="text"
              autoFocus
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('addApps.searchPlaceholder')}
              className="w-full rounded-xl border border-slate-200 bg-white py-2 text-xs text-slate-900 placeholder-slate-400 outline-none focus:border-blue-500 ltr:pl-9 ltr:pr-3 rtl:pl-3 rtl:pr-9 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          <button
            type="button"
            onClick={() => void handleBrowse()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            <span>{t('actions.browseExe')}</span>
          </button>

          <button
            type="button"
            onClick={() => void loadProcesses(includeSystem)}
            title={t('actions.refresh')}
            aria-label={t('actions.refresh')}
            className="rounded-xl border border-slate-200 p-2 text-slate-600 transition hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
          <input
            type="checkbox"
            checked={includeSystem}
            onChange={(e) => setIncludeSystem(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
          />
          <span>{t('addApps.showSystem')}</span>
        </label>

        {errorMsg && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
            {errorMsg}
          </div>
        )}

        {/* Process list */}
        <div className="max-h-72 overflow-y-auto rounded-xl border border-slate-200 bg-slate-50/40 divide-y divide-slate-100 dark:border-slate-800 dark:bg-slate-950/40 dark:divide-slate-800/80">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-10 text-xs text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>{t('addApps.loading')}</span>
            </div>
          ) : filtered.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              {t('addApps.noMatches')}
            </div>
          ) : (
            filtered.map((proc) => {
              const key = getNormalizedExeKey(proc.exe_path);
              const already = existingKeys.has(key);
              const isChecked = key in selected;
              const icon = iconCache[key];

              return (
                <button
                  key={key}
                  type="button"
                  disabled={already}
                  onClick={() => toggleSelect(proc)}
                  className={`flex w-full items-center gap-3 px-3.5 py-2.5 text-start transition ${
                    already
                      ? 'cursor-default opacity-55'
                      : isChecked
                        ? 'bg-blue-50/80 dark:bg-blue-950/40'
                        : 'hover:bg-white dark:hover:bg-slate-900'
                  }`}
                >
                  <div
                    className={`flex h-4.5 w-4.5 shrink-0 items-center justify-center rounded border ${
                      isChecked || already
                        ? 'border-blue-600 bg-blue-600 text-white'
                        : 'border-slate-300 bg-white dark:border-slate-600 dark:bg-slate-900'
                    }`}
                  >
                    {(isChecked || already) && <Check className="h-3 w-3" />}
                  </div>

                  <div className="flex h-8 w-8 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-white ring-1 ring-slate-200/80 dark:bg-slate-800 dark:ring-slate-700">
                    {icon ? (
                      <img src={icon} alt="" className="h-5 w-5 object-contain" />
                    ) : (
                      <AppWindow className="h-4 w-4 text-slate-500" />
                    )}
                  </div>

                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {proc.display_name}
                      </span>
                      <span className="rounded bg-slate-200/70 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-400">
                        {t('addApps.pidsCount', { count: proc.pids.length })}
                      </span>
                    </div>
                    <div
                      dir="ltr"
                      className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                    >
                      {proc.exe_path}
                    </div>
                  </div>

                  {already && (
                    <span className="shrink-0 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                      {t('addApps.alreadyAdded')}
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>

        {/* Drag-and-drop .exe drop zone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => void handleDrop(e)}
          className={`flex items-center justify-center gap-2 rounded-xl border border-dashed px-4 py-3 text-xs transition ${
            dragActive
              ? 'border-blue-500 bg-blue-50 text-blue-700 dark:bg-blue-950/40 dark:text-blue-300'
              : 'border-slate-300 text-slate-500 dark:border-slate-700 dark:text-slate-400'
          }`}
        >
          <Upload className="h-3.5 w-3.5" />
          <span>{t('addApps.dropHint')}</span>
        </div>
      </div>
    </Modal>
  );
}
