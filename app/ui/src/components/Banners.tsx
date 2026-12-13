import { AlertTriangle, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';

export function Banners() {
  const { t } = useTranslation();
  const elevated = useAppStore((s) => s.elevated);
  const banners = useAppStore((s) => s.banners);
  const dismissBanner = useAppStore((s) => s.dismissBanner);
  const restartAsAdmin = useAppStore((s) => s.restartAsAdmin);

  if (elevated && banners.length === 0) return null;

  return (
    <div className="flex shrink-0 flex-col gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 dark:border-slate-800 dark:bg-slate-950">
      {!elevated && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200"
        >
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <div className="font-semibold">{t('banners.notElevatedTitle')}</div>
              <div className="mt-0.5 opacity-90">{t('banners.notElevatedBody')}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void restartAsAdmin()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-amber-700"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>{t('actions.restartAdmin')}</span>
          </button>
        </div>
      )}

      {banners.map((banner) => {
        const isErr = banner.kind === 'error';
        let title = '';
        let body = banner.message;
        if (banner.code === 'DRIVER_LOAD_FAILED') {
          title = t('banners.driverFailedTitle');
          body = t('banners.driverFailedBody');
        } else if (banner.code === 'FIREWALL_SUSPECTED') {
          title = t('banners.firewallTitle');
          body = t('banners.firewallBody');
        } else if (banner.code === 'WATCHDOG_FIRED') {
          title = t('banners.watchdogTitle');
          body = t('banners.watchdogBody');
        } else if (banner.code === 'CONFIG_RECOVERED_FROM_BACKUP') {
          body = t('banners.configRecovered');
        } else if (banner.code === 'CONFIG_CORRUPT_RESET') {
          body = t('banners.configReset');
        }

        return (
          <div
            key={banner.id}
            role="status"
            className={`flex items-start justify-between gap-3 rounded-xl border px-3.5 py-2 text-xs ${
              isErr
                ? 'border-rose-300 bg-rose-50 text-rose-950 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-200'
                : 'border-amber-200 bg-amber-50/80 text-amber-950 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200'
            }`}
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                {title && <div className="font-semibold">{title}</div>}
                <div className="opacity-95">{body}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => dismissBanner(banner.id)}
              aria-label={t('actions.dismiss')}
              className="rounded p-1 opacity-70 transition hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
