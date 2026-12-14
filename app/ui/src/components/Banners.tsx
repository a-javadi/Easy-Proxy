import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  Loader2,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import { formatCommandError } from '../utils/format';

export function Banners() {
  const { t } = useTranslation();
  const elevated = useAppStore((s) => s.elevated);
  const serviceConnected = useAppStore((s) => s.serviceConnected);
  const busyEngine = useAppStore((s) => s.busyEngine);
  const busyService = useAppStore((s) => s.busyService);
  const banners = useAppStore((s) => s.banners);
  const dismissBanner = useAppStore((s) => s.dismissBanner);
  const startPrivilegedService = useAppStore((s) => s.startPrivilegedService);
  const restartAsAdmin = useAppStore((s) => s.restartAsAdmin);
  const startEngine = useAppStore((s) => s.startEngine);
  const openLogsFolder = useAppStore((s) => s.openLogsFolder);
  const ensureFirewallRule = useAppStore((s) => s.ensureFirewallRule);

  const [firewallBusy, setFirewallBusy] = useState(false);
  const [firewallError, setFirewallError] = useState<string | null>(null);
  const [logsError, setLogsError] = useState<string | null>(null);

  const canControlEngine = elevated || serviceConnected;
  if (canControlEngine && banners.length === 0) return null;

  const handleAllowFirewall = async () => {
    setFirewallBusy(true);
    setFirewallError(null);
    try {
      await ensureFirewallRule();
    } catch (err) {
      setFirewallError(formatCommandError(err, t));
    } finally {
      setFirewallBusy(false);
    }
  };

  const handleOpenLogs = async () => {
    setLogsError(null);
    try {
      await openLogsFolder();
    } catch (err) {
      setLogsError(formatCommandError(err, t));
    }
  };

  return (
    <div className="flex shrink-0 flex-col gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 dark:border-slate-800 dark:bg-slate-950">
      {!canControlEngine && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200"
        >
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <div className="font-semibold">{t('banners.serviceDisconnectedTitle')}</div>
              <div className="mt-0.5 opacity-90">{t('banners.serviceDisconnectedBody')}</div>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busyService}
              onClick={() => void startPrivilegedService()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-amber-700 disabled:opacity-50"
            >
              {busyService ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              <span>{t('actions.startService')}</span>
            </button>
            <button
              type="button"
              disabled={busyService}
              onClick={() => void restartAsAdmin()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-amber-400/80 bg-white/80 px-2.5 py-1.5 text-xs font-medium text-amber-900 transition hover:bg-white disabled:opacity-50 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-200 dark:hover:bg-amber-900/60"
            >
              <span>{t('actions.restartAdmin')}</span>
            </button>
          </div>
        </div>
      )}

      {banners.map((banner) => {
        const isErr = banner.kind === 'error';
        const isSuccess = banner.kind === 'success';
        const isDriverFailed = banner.code === 'DRIVER_LOAD_FAILED';
        const isFirewall = banner.code === 'FIREWALL_SUSPECTED';
        const isWatchdog = banner.code === 'WATCHDOG_FIRED';

        let title = '';
        let body = banner.message;
        if (isDriverFailed) {
          title = t('banners.driverFailedTitle');
          body = t('banners.driverFailedBody');
        } else if (isFirewall) {
          title = t('banners.firewallTitle');
          body = t('banners.firewallBody');
        } else if (isWatchdog) {
          title = t('banners.watchdogTitle');
          body = t('banners.watchdogBody');
        } else if (banner.code === 'FIREWALL_ALLOWED') {
          title = t('banners.firewallAllowedTitle');
          body = t('banners.firewallAllowedBody');
        } else if (banner.code === 'CONFIG_RECOVERED_FROM_BACKUP') {
          body = t('banners.configRecovered');
        } else if (banner.code === 'CONFIG_CORRUPT_RESET') {
          body = t('banners.configReset');
        }

        const containerColors = isErr
          ? 'border-rose-300 bg-rose-50 text-rose-950 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-200'
          : isSuccess
            ? 'border-emerald-300 bg-emerald-50 text-emerald-950 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-200'
            : 'border-amber-200 bg-amber-50/80 text-amber-950 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200';

        return (
          <div
            key={banner.id}
            role={isErr ? 'alert' : 'status'}
            className={`flex flex-wrap items-start justify-between gap-3 rounded-xl border px-3.5 py-2.5 text-xs ${containerColors}`}
          >
            <div className="flex min-w-0 flex-1 items-start gap-2.5">
              {isSuccess ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              )}
              <div className="min-w-0 flex-1 space-y-1">
                {title && <div className="font-semibold">{title}</div>}
                {body && <div className="opacity-95">{body}</div>}

                {isDriverFailed && (
                  <ul className="mt-1 list-disc space-y-0.5 ps-4 text-[11px] opacity-90">
                    <li>{t('banners.driverHintAntivirus')}</li>
                    <li>{t('banners.driverHintFiles')}</li>
                    <li>{t('banners.driverHintOs')}</li>
                  </ul>
                )}

                {isDriverFailed &&
                  banner.message &&
                  banner.message !== banner.code && (
                    <div
                      dir="ltr"
                      className="mt-1 truncate font-mono text-[11px] opacity-75"
                      title={banner.message}
                    >
                      {banner.message}
                    </div>
                  )}

                {isFirewall && firewallError && (
                  <div className="mt-1 font-medium text-rose-700 dark:text-rose-300">
                    {firewallError}
                  </div>
                )}

                {(isDriverFailed || isWatchdog) && logsError && (
                  <div className="mt-1 font-medium text-rose-700 dark:text-rose-300">
                    {logsError}
                  </div>
                )}
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              {isDriverFailed && (
                <button
                  type="button"
                  onClick={() => void handleOpenLogs()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-rose-800 shadow-sm transition hover:bg-rose-100/70 dark:border-rose-800 dark:bg-rose-950 dark:text-rose-200 dark:hover:bg-rose-900"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t('actions.openLogs')}</span>
                </button>
              )}

              {isFirewall && (
                <button
                  type="button"
                  disabled={firewallBusy}
                  onClick={() => void handleAllowFirewall()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-amber-700 disabled:opacity-50"
                >
                  {firewallBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  )}
                  <span>{t('actions.allowFirewall')}</span>
                </button>
              )}

              {isWatchdog && (
                <>
                  <button
                    type="button"
                    disabled={busyEngine || !canControlEngine}
                    onClick={() => void startEngine()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-rose-700 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {busyEngine ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RotateCcw className="h-3.5 w-3.5" />
                    )}
                    <span>{t('actions.restartEngine')}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleOpenLogs()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-rose-800 shadow-sm transition hover:bg-rose-100/70 dark:border-rose-800 dark:bg-rose-950 dark:text-rose-200 dark:hover:bg-rose-900"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>{t('actions.openLogs')}</span>
                  </button>
                </>
              )}

              <button
                type="button"
                onClick={() => dismissBanner(banner.id)}
                aria-label={t('actions.dismiss')}
                className="rounded p-1 opacity-70 transition hover:opacity-100"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}
