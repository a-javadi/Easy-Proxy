import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import type { DeleteProxyMode, Proxy } from '../types';
import { Modal } from './Modal';

interface DeleteProxyDialogProps {
  proxy: Proxy | null;
  onClose: () => void;
}

export function DeleteProxyDialog({ proxy, onClose }: DeleteProxyDialogProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const deleteProxy = useAppStore((s) => s.deleteProxy);

  const [mode, setMode] = useState<DeleteProxyMode>('remove_edges');
  const [busy, setBusy] = useState(false);

  if (!proxy) return null;

  const connectedCount = (config?.apps ?? []).reduce((total, app) => {
    const appMatches =
      app.target.type === 'proxy' && app.target.proxy_id === proxy.id ? 1 : 0;
    const childMatches = (app.child_rules ?? []).filter(
      (rule) => rule.target.type === 'proxy' && rule.target.proxy_id === proxy.id,
    ).length;
    return total + appMatches + childMatches;
  }, 0);
  const usedAsDefault =
    config?.settings.default_target.type === 'proxy' &&
    config.settings.default_target.proxy_id === proxy.id;
  const hasAffected = connectedCount > 0 || usedAsDefault;

  const descriptionText = usedAsDefault
    ? connectedCount > 0
      ? t('deleteProxy.descriptionWithDefault', { count: connectedCount })
      : t('deleteProxy.descriptionDefaultOnly')
    : t('deleteProxy.description', { count: connectedCount });

  const handleConfirm = async () => {
    setBusy(true);
    try {
      await deleteProxy(proxy.id, mode);
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={Boolean(proxy)}
      onClose={onClose}
      title={t('deleteProxy.title', { name: proxy.name })}
      maxWidthClass="max-w-md"
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {t('actions.cancel')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleConfirm()}
            className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
          >
            {t('actions.delete')}
          </button>
        </>
      }
    >
      {hasAffected ? (
        <div className="space-y-3 text-xs text-slate-600 dark:text-slate-300">
          <p>{descriptionText}</p>
          <div className="space-y-2">
            <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-200 p-3 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800/60">
              <input
                type="radio"
                name="delete-proxy-mode"
                checked={mode === 'remove_edges'}
                onChange={() => setMode('remove_edges')}
                className="text-blue-600"
              />
              <span className="font-medium text-slate-800 dark:text-slate-100">
                {t('deleteProxy.removeEdges')}
              </span>
            </label>
            <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-200 p-3 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800/60">
              <input
                type="radio"
                name="delete-proxy-mode"
                checked={mode === 'block_apps'}
                onChange={() => setMode('block_apps')}
                className="text-rose-600"
              />
              <span className="font-medium text-slate-800 dark:text-slate-100">
                {t('deleteProxy.blockApps')}
              </span>
            </label>
          </div>
        </div>
      ) : (
        <p className="text-xs text-slate-600 dark:text-slate-300">
          {t('deleteProxy.simpleDescription', { name: proxy.name })}
        </p>
      )}
    </Modal>
  );
}
