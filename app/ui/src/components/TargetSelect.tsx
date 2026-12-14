import { useTranslation } from 'react-i18next';
import type { Proxy, ProxyHealth, Target } from '../types';

export function targetToSelectValue(target: Target): string {
  if (target.type === 'direct') return 'direct';
  if (target.type === 'block') return 'block';
  return `proxy:${target.proxy_id}`;
}

export function selectValueToTarget(val: string): Target {
  if (val === 'direct') return { type: 'direct' };
  if (val === 'block') return { type: 'block' };
  return { type: 'proxy', proxy_id: val.slice('proxy:'.length) };
}

interface TargetSelectProps {
  value: Target;
  proxies: Proxy[];
  proxyHealth?: Record<string, ProxyHealth>;
  ariaLabel: string;
  title?: string;
  className?: string;
  disabled?: boolean;
  onChange: (target: Target) => void;
}

export function TargetSelect({
  value,
  proxies,
  proxyHealth = {},
  ariaLabel,
  title,
  className,
  disabled = false,
  onChange,
}: TargetSelectProps) {
  const { t } = useTranslation();
  const selectVal = targetToSelectValue(value);
  const hasMissingProxy =
    value.type === 'proxy' && !proxies.some((proxy) => proxy.id === value.proxy_id);

  return (
    <select
      aria-label={ariaLabel}
      title={title}
      value={selectVal}
      disabled={disabled}
      onChange={(e) => onChange(selectValueToTarget(e.target.value))}
      className={className}
    >
      <option value="direct">{t('list.targetDirect')}</option>
      <option value="block">{t('list.targetBlock')}</option>
      {proxies.map((p) => {
        const h = proxyHealth[p.id];
        const suffix =
          h?.ok && h.latency_ms !== null
            ? h.state === 'slow'
              ? ` (${h.latency_ms}ms · ${t('health.slow')})`
              : ` (${h.latency_ms}ms)`
            : h && !h.ok && h.state === 'down'
              ? ` (${t('health.down')})`
              : '';
        return (
          <option key={p.id} value={`proxy:${p.id}`}>
            {p.name} — {p.kind.toUpperCase()} {p.host}:{p.port}
            {suffix}
          </option>
        );
      })}
      {hasMissingProxy && (
        <option value={selectVal}>{t('connections.viaUnknownProxy')}</option>
      )}
    </select>
  );
}
