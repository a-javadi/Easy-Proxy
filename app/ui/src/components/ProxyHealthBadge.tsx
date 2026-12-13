import { AlertTriangle, CheckCircle2, HelpCircle, Loader2, WifiOff } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { ProxyHealth } from '../types';

interface ProxyHealthBadgeProps {
  health?: ProxyHealth;
  testing?: boolean;
}

export function ProxyHealthBadge({ health, testing = false }: ProxyHealthBadgeProps) {
  const { t } = useTranslation();

  if (testing) {
    return (
      <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-blue-600 dark:text-blue-400">
        <span className="h-2 w-2 animate-pulse rounded-full bg-blue-500" aria-hidden="true" />
        <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
        <span>{t('actions.testing')}</span>
      </span>
    );
  }

  if (!health || health.state === 'unknown') {
    return (
      <span
        title={t('health.unknownTooltip')}
        className="inline-flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400"
      >
        <span className="h-2 w-2 rounded-full bg-slate-300 dark:bg-slate-600" aria-hidden="true" />
        <HelpCircle className="h-3 w-3" aria-hidden="true" />
        <span>{t('health.unknown')}</span>
      </span>
    );
  }

  if (health.ok) {
    const ms = health.latency_ms ?? 0;
    const degraded = health.state === 'degraded';
    if (degraded) {
      return (
        <span
          title={t('health.degradedTooltip', { ms })}
          className="inline-flex items-center gap-1.5 text-[11px] font-medium text-amber-600 dark:text-amber-400"
        >
          <span className="h-2 w-2 rounded-full bg-amber-500" aria-hidden="true" />
          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
          <span dir="ltr" className="tabular-nums">
            {t('health.degraded', { ms })}
          </span>
        </span>
      );
    }

    return (
      <span
        title={t('health.okTooltip', { ms })}
        className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-400"
      >
        <span className="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        <span dir="ltr" className="tabular-nums">
          {t('health.ok', { ms })}
        </span>
      </span>
    );
  }

  const errTooltip = health.error
    ? t('health.downTooltip', { error: health.error })
    : t('health.down');

  return (
    <span
      title={errTooltip}
      className="inline-flex items-center gap-1.5 text-[11px] font-medium text-rose-600 dark:text-rose-400"
    >
      <span className="h-2 w-2 rounded-full bg-rose-500" aria-hidden="true" />
      <WifiOff className="h-3 w-3" aria-hidden="true" />
      <span>{t('health.down')}</span>
    </span>
  );
}
