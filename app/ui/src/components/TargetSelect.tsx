import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import type { NetworkAdapterInfo, Proxy, ProxyHealth, Target } from '../types';

export function targetToSelectValue(target: Target): string {
  if (target.type === 'direct') return 'direct';
  if (target.type === 'block') return 'block';
  if (target.type === 'adapter') return `adapter:${target.adapter_id}`;
  return `proxy:${target.proxy_id}`;
}

export function selectValueToTarget(val: string): Target {
  if (val === 'direct') return { type: 'direct' };
  if (val === 'block') return { type: 'block' };
  if (val.startsWith('adapter:')) {
    return { type: 'adapter', adapter_id: val.slice('adapter:'.length) };
  }
  return { type: 'proxy', proxy_id: val.slice('proxy:'.length) };
}

interface TargetSelectProps {
  value: Target;
  proxies: Proxy[];
  adapters?: NetworkAdapterInfo[];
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
  adapters,
  proxyHealth = {},
  ariaLabel,
  title,
  className,
  disabled = false,
  onChange,
}: TargetSelectProps) {
  const { t } = useTranslation();
  const storeAdapters = useAppStore((s) => s.networkAdapters);
  const resolvedAdapters = adapters ?? storeAdapters;
  const selectVal = targetToSelectValue(value);
  const hasMissingProxy =
    value.type === 'proxy' && !proxies.some((proxy) => proxy.id === value.proxy_id);
  const hasMissingAdapter =
    value.type === 'adapter' && !resolvedAdapters.some((a) => a.id === value.adapter_id);

  const sortedAdapters = [...resolvedAdapters].sort((a, b) => {
    if (a.is_up !== b.is_up) return a.is_up ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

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
      {proxies.length > 0 && (
        <optgroup label={t('canvas.proxiesColumn')}>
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
        </optgroup>
      )}
      {sortedAdapters.length > 0 && (
        <optgroup label={t('adapters.groupLabel')}>
          {sortedAdapters.map((a) => {
            const ip = a.ipv4_addrs[0] ?? a.ipv6_addrs[0];
            const details = [
              a.is_up ? null : t('adapters.offline'),
              ip ?? null,
            ]
              .filter(Boolean)
              .join(' · ');
            return (
              <option key={a.id} value={`adapter:${a.id}`}>
                {a.name}
                {details ? ` (${details})` : ''}
              </option>
            );
          })}
        </optgroup>
      )}
      {hasMissingProxy && (
        <option value={selectVal}>{t('connections.viaUnknownProxy')}</option>
      )}
      {hasMissingAdapter && (
        <option value={selectVal}>
          {t('adapters.missingAdapterOption', { id: value.adapter_id })}
        </option>
      )}
    </select>
  );
}
