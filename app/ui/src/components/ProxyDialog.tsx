import { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  KeyRound,
  Link2,
  Loader2,
  Network,
  RefreshCw,
  WifiOff,
  Zap,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api/tauri';
import { useAppStore } from '../store/useAppStore';
import {
  isCommandError,
  type Proxy,
  type ProxyHealth,
  type ProxyInput,
  type ProxyKind,
} from '../types';
import { Modal } from './Modal';

interface ProxyDialogProps {
  open: boolean;
  editingProxy: Proxy | null;
  onClose: () => void;
}

export function ProxyDialog({ open, editingProxy, onClose }: ProxyDialogProps) {
  const { t } = useTranslation();
  const addProxy = useAppStore((s) => s.addProxy);
  const updateProxy = useAppStore((s) => s.updateProxy);
  const allProxies = useAppStore((s) => s.config?.proxies ?? []);
  const networkAdapters = useAppStore((s) => s.networkAdapters);
  const loadingAdapters = useAppStore((s) => s.loadingAdapters);
  const refreshNetworkAdapters = useAppStore((s) => s.refreshNetworkAdapters);

  const [urlInput, setUrlInput] = useState('');
  const [name, setName] = useState('');
  const [kind, setKind] = useState<ProxyKind>('socks5');
  const [host, setHost] = useState('127.0.0.1');
  const [port, setPort] = useState('10808');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [clearSavedPassword, setClearSavedPassword] = useState(false);
  const [adapterId, setAdapterId] = useState<string>('');
  const [upstreamProxyId, setUpstreamProxyId] = useState<string>('');

  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<ProxyHealth | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setUrlInput('');
    setTestResult(null);
    setErrorMsg(null);
    setClearSavedPassword(false);
    setPassword('');

    if (editingProxy) {
      setName(editingProxy.name);
      setKind(editingProxy.kind);
      setHost(editingProxy.host);
      setPort(String(editingProxy.port));
      setUsername(editingProxy.username ?? '');
      setAdapterId(editingProxy.adapter_id ?? '');
      setUpstreamProxyId(editingProxy.upstream_proxy_id ?? '');
    } else {
      setName('');
      setKind('socks5');
      setHost('127.0.0.1');
      setPort('10808');
      setUsername('');
      setAdapterId('');
      setUpstreamProxyId('');
    }
  }, [open, editingProxy]);

  const sortedAdapters = useMemo(
    () =>
      [...networkAdapters].sort((a, b) => {
        if (a.is_up !== b.is_up) return a.is_up ? -1 : 1;
        return a.name.localeCompare(b.name);
      }),
    [networkAdapters],
  );
  const hasMissingSelectedAdapter =
    Boolean(adapterId) && !networkAdapters.some((a) => a.id === adapterId);

  // Exclude self and any proxy whose upstream chain leads back to self (prevents cycles).
  const candidateUpstreams = useMemo(() => {
    const byId = new Map(allProxies.map((p) => [p.id, p]));
    const wouldCycle = (candidateId: string): boolean => {
      if (!editingProxy) return false;
      let cur: string | null | undefined = candidateId;
      const seen = new Set<string>();
      while (cur) {
        if (cur === editingProxy.id) return true;
        if (seen.has(cur)) return true;
        seen.add(cur);
        cur = byId.get(cur)?.upstream_proxy_id;
      }
      return false;
    };
    return allProxies.filter(
      (p) => p.id !== editingProxy?.id && !wouldCycle(p.id),
    );
  }, [allProxies, editingProxy]);

  const formatError = (err: unknown): string => {
    if (isCommandError(err)) {
      const key = `errors.${err.code}`;
      const translated = t(key, { defaultValue: '' });
      return translated || t('errors.GENERIC', { message: err.message });
    }
    return t('errors.GENERIC', { message: err instanceof Error ? err.message : String(err) });
  };

  const buildPayload = (): ProxyInput | null => {
    const parsedPort = Number.parseInt(port, 10);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setErrorMsg(t('errors.INVALID_PROXY_PORT'));
      return null;
    }
    const trimmedName = name.trim() || `${kind.toUpperCase()} ${host.trim()}:${parsedPort}`;
    const trimmedHost = host.trim();
    if (!trimmedHost) {
      setErrorMsg(t('errors.INVALID_PROXY_HOST'));
      return null;
    }

    let passwordField: string | null | undefined;
    if (editingProxy) {
      if (clearSavedPassword) {
        passwordField = '';
      } else if (password.length > 0) {
        passwordField = password;
      } else {
        passwordField = null; // keep existing in Credential Manager
      }
    } else {
      passwordField = password.length > 0 ? password : null;
    }

    return {
      name: trimmedName,
      kind,
      host: trimmedHost,
      port: parsedPort,
      username: username.trim() || null,
      password: passwordField,
      adapter_id: upstreamProxyId ? null : adapterId || null,
      upstream_proxy_id: upstreamProxyId || null,
    };
  };

  const handleImportUrl = async () => {
    if (!urlInput.trim()) return;
    setErrorMsg(null);
    setTestResult(null);
    try {
      const parsed = await api.importProxyUrl(urlInput.trim());
      setKind(parsed.kind);
      setHost(parsed.host);
      setPort(String(parsed.port));
      setUsername(parsed.username ?? '');
      if (parsed.password) {
        setPassword(parsed.password);
        setClearSavedPassword(false);
      }
      if (!name.trim()) {
        setName(parsed.suggested_name);
      }
    } catch (err) {
      setErrorMsg(formatError(err));
    }
  };

  const handleTest = async () => {
    setErrorMsg(null);
    setTestResult(null);
    const payload = buildPayload();
    if (!payload) return;
    setTesting(true);
    try {
      const res = await api.testProxyDraft(payload, editingProxy?.id ?? null);
      setTestResult(res);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setTesting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const payload = buildPayload();
    if (!payload) return;
    setSaving(true);
    try {
      if (editingProxy) {
        await updateProxy(editingProxy.id, payload);
      } else {
        await addProxy(payload);
      }
      onClose();
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={editingProxy ? t('proxyDialog.editTitle') : t('proxyDialog.addTitle')}
      footer={
        <>
          <button
            type="button"
            disabled={testing || saving}
            onClick={() => void handleTest()}
            className="me-auto inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            {testing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Zap className="h-3.5 w-3.5" />
            )}
            <span>{testing ? t('actions.testing') : t('proxyDialog.testBtn')}</span>
          </button>

          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {t('actions.cancel')}
          </button>
          <button
            type="submit"
            form="proxy-dialog-form"
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700 disabled:opacity-50"
          >
            {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            <span>{t('actions.save')}</span>
          </button>
        </>
      }
    >
      <form id="proxy-dialog-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {/* Quick URL import */}
        <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
          <label className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
            <Link2 className="h-3.5 w-3.5" />
            <span>{t('proxyDialog.urlLabel')}</span>
          </label>
          <div className="flex gap-2">
            <input
              type="text"
              dir="ltr"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder={t('proxyDialog.urlPlaceholder')}
              className="flex-1 rounded-xl border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder-slate-400 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            <button
              type="button"
              onClick={() => void handleImportUrl()}
              className="shrink-0 rounded-xl bg-slate-900 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900"
            >
              {t('proxyDialog.importBtn')}
            </button>
          </div>
        </div>

        {/* Name + Protocol */}
        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2">
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('proxyDialog.nameLabel')}
            </label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('proxyDialog.namePlaceholder')}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('proxyDialog.typeLabel')}
            </label>
            <select
              value={kind}
              onChange={(e) => setKind(e.target.value as ProxyKind)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="socks5">SOCKS5</option>
              <option value="http">HTTP CONNECT</option>
            </select>
          </div>
        </div>

        {/* Host + Port */}
        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2">
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('proxyDialog.hostLabel')}
            </label>
            <input
              type="text"
              dir="ltr"
              required
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder={t('proxyDialog.hostPlaceholder')}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('proxyDialog.portLabel')}
            </label>
            <input
              type="number"
              dir="ltr"
              min={1}
              max={65535}
              required
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        {/* Username + Password */}
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('proxyDialog.usernameLabel')}
            </label>
            <input
              type="text"
              dir="ltr"
              autoComplete="off"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('proxyDialog.passwordLabel')}
            </label>
            <input
              type="password"
              dir="ltr"
              autoComplete="new-password"
              disabled={clearSavedPassword}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={editingProxy?.credential_key ? t('proxyDialog.passwordKeepHint') : ''}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-indigo-500 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        {editingProxy?.credential_key && (
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input
              type="checkbox"
              checked={clearSavedPassword}
              onChange={(e) => {
                setClearSavedPassword(e.target.checked);
                if (e.target.checked) setPassword('');
              }}
              className="h-3.5 w-3.5 rounded border-slate-300 text-rose-600"
            />
            <span>{t('proxyDialog.clearPassword')}</span>
          </label>
        )}

        {/* Upstream Proxy (Chaining) */}
        <div>
          <label className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
            <Link2 className="h-3.5 w-3.5 text-indigo-600 dark:text-indigo-400" />
            <span>{t('proxyDialog.upstreamLabel')}</span>
          </label>
          <select
            value={upstreamProxyId}
            onChange={(e) => {
              const next = e.target.value;
              setUpstreamProxyId(next);
              if (next) setAdapterId('');
            }}
            className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            <option value="">{t('proxyDialog.upstreamNone')}</option>
            {candidateUpstreams.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.kind.toUpperCase()} · {p.host}:{p.port})
              </option>
            ))}
          </select>
          <p className="mt-1 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
            {t('proxyDialog.upstreamHint')}
          </p>
        </div>

        {/* Outbound Network Adapter */}
        <div>
          <div className="mb-1 flex items-center justify-between gap-2">
            <label className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
              <Network className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400" />
              <span>{t('proxyDialog.adapterLabel')}</span>
            </label>
            <button
              type="button"
              disabled={loadingAdapters || Boolean(upstreamProxyId)}
              onClick={() => void refreshNetworkAdapters()}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-teal-700 hover:underline disabled:opacity-50 dark:text-teal-400"
            >
              <RefreshCw className={`h-3 w-3 ${loadingAdapters ? 'animate-spin' : ''}`} />
              <span>{t('adapters.refresh')}</span>
            </button>
          </div>
          <select
            value={upstreamProxyId ? '' : adapterId}
            disabled={Boolean(upstreamProxyId)}
            onChange={(e) => setAdapterId(e.target.value)}
            className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-teal-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            <option value="">{t('adapters.defaultRoute')}</option>
            {sortedAdapters.map((adapter) => {
              const ip = adapter.ipv4_addrs[0] ?? adapter.ipv6_addrs[0];
              const meta = [
                adapter.is_up ? t('adapters.online') : t('adapters.offline'),
                ip ?? null,
              ]
                .filter(Boolean)
                .join(' · ');
              return (
                <option key={adapter.id} value={adapter.id}>
                  {adapter.name} ({meta})
                </option>
              );
            })}
            {hasMissingSelectedAdapter && (
              <option value={adapterId}>
                {t('adapters.missingAdapterOption', { id: adapterId })}
              </option>
            )}
          </select>
          <p className="mt-1 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
            {upstreamProxyId ? t('proxyDialog.adapterClearedByChain') : t('proxyDialog.adapterHint')}
          </p>
        </div>

        <div className="flex items-start gap-2 rounded-xl bg-slate-100/80 px-3 py-2 text-[11px] text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
          <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0 text-indigo-500" />
          <span>{t('proxyDialog.credNote')}</span>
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
                <span>{t('proxyDialog.testOk', { ms: testResult.latency_ms ?? 0 })}</span>
              </>
            ) : (
              <>
                <WifiOff className="h-4 w-4 shrink-0" />
                <span className="break-all">
                  {t('proxyDialog.testFailed', { error: testResult.error ?? 'Unknown error' })}
                </span>
              </>
            )}
          </div>
        )}

        {errorMsg && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
            {errorMsg}
          </div>
        )}
      </form>
    </Modal>
  );
}
