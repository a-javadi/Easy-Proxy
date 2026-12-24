import { useEffect, useState } from 'react';
import { CheckCircle2, Globe2, Loader2, ShieldAlert, Zap } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import {
  isCommandError,
  type DnsHealth,
  type DnsKind,
  type DnsServer,
  type DnsServerInput,
  type Target,
} from '../types';
import { Modal } from './Modal';
import { TargetSelect } from './TargetSelect';

interface DnsDialogProps {
  open: boolean;
  editingDns: DnsServer | null;
  onClose: () => void;
}

const DNS_PRESETS: Array<{ label: string; kind: DnsKind; endpoint: string; tls_server_name?: string }> = [
  { label: 'Cloudflare 1.1.1.1', kind: 'udp', endpoint: '1.1.1.1' },
  { label: 'Cloudflare DoH', kind: 'doh', endpoint: 'https://cloudflare-dns.com/dns-query' },
  { label: 'Google 8.8.8.8', kind: 'udp', endpoint: '8.8.8.8' },
  { label: 'Google DoH', kind: 'doh', endpoint: 'https://dns.google/dns-query' },
  { label: 'Quad9 DoT', kind: 'dot', endpoint: '9.9.9.9', tls_server_name: 'dns.quad9.net' },
  { label: 'AdGuard DoH', kind: 'doh', endpoint: 'https://dns.adguard-dns.com/dns-query' },
];

export function DnsDialog({ open, editingDns, onClose }: DnsDialogProps) {
  const { t } = useTranslation();
  const addDnsServer = useAppStore((s) => s.addDnsServer);
  const updateDnsServer = useAppStore((s) => s.updateDnsServer);
  const testDnsServer = useAppStore((s) => s.testDnsServer);
  const proxies = useAppStore((s) => s.config?.proxies ?? []);
  const proxyHealth = useAppStore((s) => s.proxyHealth);

  const [name, setName] = useState('');
  const [kind, setKind] = useState<DnsKind>('doh');
  const [endpoint, setEndpoint] = useState('https://cloudflare-dns.com/dns-query');
  const [port, setPort] = useState('');
  const [tlsName, setTlsName] = useState('');
  const [routeVia, setRouteVia] = useState<Target>({ type: 'direct' });
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<DnsHealth | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setTestResult(null);
    if (editingDns) {
      setName(editingDns.name);
      setKind(editingDns.kind);
      setEndpoint(editingDns.endpoint);
      setPort(editingDns.port ? String(editingDns.port) : '');
      setTlsName(editingDns.tls_server_name ?? '');
      setRouteVia(editingDns.route_via ?? { type: 'direct' });
    } else {
      setName('');
      setKind('doh');
      setEndpoint('https://cloudflare-dns.com/dns-query');
      setPort('');
      setTlsName('');
      setRouteVia({ type: 'direct' });
    }
  }, [open, editingDns]);

  const formatErr = (err: unknown): string => {
    if (isCommandError(err)) {
      const tr = t(`errors.${err.code}`, { defaultValue: '' });
      return tr || err.message;
    }
    return err instanceof Error ? err.message : String(err);
  };

  const buildInput = (): DnsServerInput | null => {
    const ep = endpoint.trim();
    if (!ep) {
      setErrorMsg(t('dns.endpointRequired'));
      return null;
    }
    let parsedPort: number | null = null;
    if (port.trim()) {
      const n = Number.parseInt(port.trim(), 10);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setErrorMsg(t('dns.invalidPort'));
        return null;
      }
      parsedPort = n;
    }
    return {
      name: name.trim() || `${kind.toUpperCase()} ${ep}`,
      kind,
      endpoint: ep,
      port: parsedPort,
      tls_server_name: tlsName.trim() || null,
      route_via: routeVia,
    };
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const input = buildInput();
    if (!input) return;
    setSaving(true);
    try {
      if (editingDns) {
        await updateDnsServer(editingDns.id, input);
      } else {
        await addDnsServer(input);
      }
      onClose();
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    if (!editingDns) return;
    setTesting(true);
    setTestResult(null);
    setErrorMsg(null);
    try {
      const input = buildInput();
      if (!input) return;
      await updateDnsServer(editingDns.id, input);
      const res = await testDnsServer(editingDns.id);
      setTestResult(res);
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setTesting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={editingDns ? t('dns.editTitle') : t('dns.addTitle')}
      maxWidthClass="max-w-lg"
    >
      <form onSubmit={(e) => void handleSave(e)} className="space-y-4">
        {/* Quick presets */}
        <div>
          <div className="mb-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            {t('dns.presets')}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {DNS_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  setName(preset.label);
                  setKind(preset.kind);
                  setEndpoint(preset.endpoint);
                  setPort('');
                  setTlsName(preset.tls_server_name ?? '');
                }}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-700 transition hover:border-cyan-400 hover:bg-cyan-50 hover:text-cyan-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-cyan-600 dark:hover:bg-cyan-950/40"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('dns.nameLabel')}
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Cloudflare DoH"
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('dns.kindLabel')}
            </label>
            <select
              value={kind}
              onChange={(e) => setKind(e.target.value as DnsKind)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="udp">UDP (53)</option>
              <option value="tcp">TCP (53)</option>
              <option value="doh">DoH (HTTPS)</option>
              <option value="dot">DoT (TLS 853)</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <div className="sm:col-span-3">
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('dns.endpointLabel')}
            </label>
            <input
              dir="ltr"
              type="text"
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
              placeholder={kind === 'doh' ? 'https://cloudflare-dns.com/dns-query' : '1.1.1.1'}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('dns.portLabel')}
            </label>
            <input
              dir="ltr"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              placeholder={kind === 'doh' ? '443' : kind === 'dot' ? '853' : '53'}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        {(kind === 'dot' || kind === 'doh') && (
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('dns.tlsNameLabel')}
            </label>
            <input
              dir="ltr"
              type="text"
              value={tlsName}
              onChange={(e) => setTlsName(e.target.value)}
              placeholder="dns.quad9.net"
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        )}

        <div>
          <label className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
            <Globe2 className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
            <span>{t('dns.routeViaLabel')}</span>
          </label>
          <TargetSelect
            ariaLabel={t('dns.routeViaLabel')}
            value={routeVia}
            proxies={proxies}
            proxyHealth={proxyHealth}
            onChange={setRouteVia}
            className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
          <p className="mt-1 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
            {t('dns.routeViaHint')}
          </p>
        </div>

        {testResult && (
          <div
            className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-xs ${
              testResult.ok
                ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300'
                : 'border-rose-200 bg-rose-50 text-rose-800 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300'
            }`}
          >
            {testResult.ok ? (
              <>
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  {t('dns.testOk', {
                    ms: testResult.latency_ms ?? 0,
                    ip: testResult.resolved_ip ?? '—',
                  })}
                </span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>{testResult.error ?? t('dns.testFailed')}</span>
              </>
            )}
          </div>
        )}

        {errorMsg && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
            {errorMsg}
          </div>
        )}

        <div className="flex items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
          {editingDns ? (
            <button
              type="button"
              disabled={testing || saving}
              onClick={() => void handleTest()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
              <span>{t('actions.test')}</span>
            </button>
          ) : (
            <span />
          )}

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              {t('actions.cancel')}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-700 disabled:opacity-50"
            >
              {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              <span>{t('actions.save')}</span>
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
