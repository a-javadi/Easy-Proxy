import { useEffect, useState } from 'react';
import { Loader2, Play, Radio, Square, Wifi } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import {
  isCommandError,
  type HotspotBand,
  type HotspotConfig,
  type HotspotUdpPolicy,
  type Target,
} from '../types';
import { Modal } from './Modal';
import { TargetSelect } from './TargetSelect';

interface HotspotDialogProps {
  open: boolean;
  onClose: () => void;
}

export function HotspotDialog({ open, onClose }: HotspotDialogProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const hotspotStatus = useAppStore((s) => s.hotspotStatus);
  const busyHotspot = useAppStore((s) => s.busyHotspot);
  const networkAdapters = useAppStore((s) => s.networkAdapters);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const saveHotspotConfig = useAppStore((s) => s.saveHotspotConfig);
  const startHotspot = useAppStore((s) => s.startHotspot);
  const stopHotspot = useAppStore((s) => s.stopHotspot);
  const refreshHotspotStatus = useAppStore((s) => s.refreshHotspotStatus);

  const [sourceAdapterId, setSourceAdapterId] = useState<string>('');
  const [ssid, setSsid] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [band, setBand] = useState<HotspotBand>('auto');
  const [proxyTarget, setProxyTarget] = useState<Target>({ type: 'direct' });
  const [udpPolicy, setUdpPolicy] = useState<HotspotUdpPolicy>('block');
  const [dnsServerId, setDnsServerId] = useState<string>('');
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    const hs = config?.hotspot;
    setSourceAdapterId(hs?.source_adapter_id ?? hotspotStatus?.source_adapter_id ?? '');
    setSsid(hs?.ssid ?? hotspotStatus?.ssid ?? 'Easy-Proxy-AP');
    setPassphrase('');
    setBand(hs?.band ?? hotspotStatus?.band ?? 'auto');
    setProxyTarget(hs?.proxy_target ?? { type: 'direct' });
    setUdpPolicy(hs?.client_udp_policy ?? 'block');
    setDnsServerId(hs?.dns_server_id ?? '');
    void refreshHotspotStatus();
  }, [open, config?.hotspot, hotspotStatus?.band, hotspotStatus?.source_adapter_id, hotspotStatus?.ssid, refreshHotspotStatus]);

  const buildConfig = (): HotspotConfig => ({
    enabled: Boolean(config?.hotspot?.enabled),
    source_adapter_id: sourceAdapterId || null,
    ssid: ssid.trim() || null,
    credential_key: config?.hotspot?.credential_key ?? null,
    band,
    proxy_target: proxyTarget,
    client_udp_policy: udpPolicy,
    dns_server_id: dnsServerId || null,
  });

  const formatErr = (err: unknown): string => {
    if (isCommandError(err)) {
      const tr = t(`errors.${err.code}`, { defaultValue: '' });
      return tr || err.message;
    }
    return err instanceof Error ? err.message : String(err);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSaving(true);
    try {
      await saveHotspotConfig(buildConfig(), passphrase || null);
      setPassphrase('');
      onClose();
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async () => {
    setErrorMsg(null);
    try {
      if (hotspotStatus?.active) {
        await stopHotspot();
      } else {
        await startHotspot(buildConfig(), passphrase || null);
        setPassphrase('');
      }
    } catch (err) {
      setErrorMsg(formatErr(err));
    }
  };

  const sortedAdapters = [...networkAdapters].sort((a, b) => {
    if (a.is_up !== b.is_up) return a.is_up ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('hotspot.dialogTitle')}
      maxWidthClass="max-w-lg"
    >
      <form onSubmit={(e) => void handleSave(e)} className="space-y-4 text-xs">
        {/* Live status banner */}
        <div
          className={`flex items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 ${
            hotspotStatus?.active
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200'
              : hotspotStatus && !hotspotStatus.supported
                ? 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200'
                : 'border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300'
          }`}
        >
          <div className="flex min-w-0 items-center gap-2">
            <Radio className="h-4 w-4 shrink-0" />
            <div className="min-w-0">
              <div className="font-semibold">
                {hotspotStatus?.active
                  ? t('hotspot.statusActive')
                  : hotspotStatus && !hotspotStatus.supported
                    ? t('hotspot.statusUnsupported')
                    : t('hotspot.statusStopped')}
              </div>
              <div className="truncate text-[11px] opacity-85">
                {hotspotStatus?.active
                  ? t('hotspot.activeSummary', {
                      count: hotspotStatus.client_count,
                      subnet: hotspotStatus.subnet_cidr ?? '192.168.137.0/24',
                    })
                  : hotspotStatus?.error ?? t('hotspot.stoppedHint')}
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={busyHotspot}
            onClick={() => void handleToggle()}
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold text-white transition disabled:opacity-50 ${
              hotspotStatus?.active
                ? 'bg-rose-600 hover:bg-rose-700'
                : 'bg-emerald-600 hover:bg-emerald-700'
            }`}
          >
            {busyHotspot ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : hotspotStatus?.active ? (
              <Square className="h-3.5 w-3.5 fill-current" />
            ) : (
              <Play className="h-3.5 w-3.5 fill-current" />
            )}
            <span>{hotspotStatus?.active ? t('actions.stop') : t('actions.start')}</span>
          </button>
        </div>

        {/* Source adapter */}
        <div>
          <label className="mb-1 block font-medium text-slate-700 dark:text-slate-300">
            {t('hotspot.sourceAdapterLabel')}
          </label>
          <select
            value={sourceAdapterId}
            onChange={(e) => setSourceAdapterId(e.target.value)}
            className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            <option value="">{t('hotspot.sourceAdapterAuto')}</option>
            {sortedAdapters.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
                {a.is_up ? '' : ` (${t('adapters.offline')})`}
                {a.ipv4_addrs[0] ? ` · ${a.ipv4_addrs[0]}` : ''}
              </option>
            ))}
          </select>
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {t('hotspot.sourceAdapterHint')}
          </p>
        </div>

        {/* SSID & Band */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <label className="mb-1 flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
              <Wifi className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
              <span>{t('hotspot.ssidLabel')}</span>
            </label>
            <input
              dir="ltr"
              type="text"
              maxLength={32}
              value={ssid}
              onChange={(e) => setSsid(e.target.value)}
              placeholder="Easy-Proxy-AP"
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="mb-1 block font-medium text-slate-700 dark:text-slate-300">
              {t('hotspot.bandLabel')}
            </label>
            <select
              value={band}
              onChange={(e) => setBand(e.target.value as HotspotBand)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="auto">{t('hotspot.bandAuto')}</option>
              <option value="ghz24">2.4 GHz</option>
              <option value="ghz5">5 GHz</option>
            </select>
          </div>
        </div>

        {/* WPA2 passphrase */}
        <div>
          <label className="mb-1 block font-medium text-slate-700 dark:text-slate-300">
            {t('hotspot.passphraseLabel')}
          </label>
          <input
            dir="ltr"
            type="password"
            minLength={8}
            maxLength={63}
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            placeholder={
              config?.hotspot?.credential_key
                ? t('hotspot.passphraseKeepHint')
                : t('hotspot.passphrasePlaceholder')
            }
            className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
          <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {t('hotspot.credNote')}
          </p>
        </div>

        {/* Phase 3: Proxied Hotspot routing */}
        <div className="space-y-3 border-t border-slate-100 pt-3 dark:border-slate-800">
          <div>
            <label className="mb-1 block font-medium text-slate-700 dark:text-slate-300">
              {t('hotspot.proxyTargetLabel')}
            </label>
            <TargetSelect
              ariaLabel={t('hotspot.proxyTargetLabel')}
              value={proxyTarget}
              proxies={config?.proxies ?? []}
              proxyHealth={proxyHealth}
              onChange={setProxyTarget}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              {t('hotspot.proxyTargetHint')}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium text-slate-700 dark:text-slate-300">
                {t('hotspot.dnsLabel')}
              </label>
              <select
                value={dnsServerId}
                onChange={(e) => setDnsServerId(e.target.value)}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="">{t('dns.systemDns')}</option>
                {(config?.dns_servers ?? []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.kind.toUpperCase()})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700 dark:text-slate-300">
                {t('hotspot.udpPolicyLabel')}
              </label>
              <select
                value={udpPolicy}
                onChange={(e) => setUdpPolicy(e.target.value as HotspotUdpPolicy)}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="block">{t('hotspot.udpBlock')}</option>
                <option value="direct">{t('hotspot.udpDirect')}</option>
              </select>
            </div>
          </div>
        </div>

        {errorMsg && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
            {errorMsg}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            {t('actions.cancel')}
          </button>
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-xl bg-violet-600 px-4 py-1.5 font-semibold text-white transition hover:bg-violet-700 disabled:opacity-50"
          >
            {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            <span>{t('actions.save')}</span>
          </button>
        </div>
      </form>
    </Modal>
  );
}
