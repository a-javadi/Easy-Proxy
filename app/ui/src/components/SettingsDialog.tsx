import { useEffect, useState } from 'react';
import { Info, Loader2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import { isCommandError, type DomainMode, type Ipv6Policy } from '../types';
import { Modal } from './Modal';

interface SettingsDialogProps {
  open: boolean;
  onClose: () => void;
}

export function SettingsDialog({ open, onClose }: SettingsDialogProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const configPath = useAppStore((s) => s.configPath);
  const updateSettings = useAppStore((s) => s.updateSettings);

  const [language, setLanguage] = useState('system');
  const [theme, setTheme] = useState('system');
  const [startOnLaunch, setStartOnLaunch] = useState(false);
  const [proxyLan, setProxyLan] = useState(false);
  const [blockQuic, setBlockQuic] = useState(true);
  const [failClosed, setFailClosed] = useState(true);
  const [ipv6Policy, setIpv6Policy] = useState<Ipv6Policy>('redirect');
  const [domainMode, setDomainMode] = useState<DomainMode>('auto');
  const [testUrl, setTestUrl] = useState('');
  const [bypassText, setBypassText] = useState('');
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !config) return;
    const s = config.settings;
    setLanguage(s.language);
    setTheme(s.theme);
    setStartOnLaunch(s.start_engine_on_launch);
    setProxyLan(s.proxy_lan);
    setBlockQuic(s.block_quic_for_proxied);
    setFailClosed(s.fail_closed);
    setIpv6Policy(s.ipv6_policy_for_proxied);
    setDomainMode(s.domain_mode);
    setTestUrl(s.test_url);
    setBypassText(s.bypass_cidrs.join('\n'));
    setErrorMsg(null);
  }, [open, config]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    const bypassCidrs = bypassText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    try {
      await updateSettings({
        language,
        theme,
        start_engine_on_launch: startOnLaunch,
        proxy_lan: proxyLan,
        block_quic_for_proxied: blockQuic,
        fail_closed: failClosed,
        ipv6_policy_for_proxied: ipv6Policy,
        domain_mode: domainMode,
        test_url: testUrl.trim() || 'http://cp.cloudflare.com/generate_204',
        bypass_cidrs: bypassCidrs,
      });
      onClose();
    } catch (err) {
      if (isCommandError(err)) {
        setErrorMsg(t(`errors.${err.code}`, { defaultValue: err.message }));
      } else {
        setErrorMsg(String(err));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('settings.title')}
      maxWidthClass="max-w-xl"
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
            type="submit"
            form="settings-form"
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            <span>{t('actions.save')}</span>
          </button>
        </>
      }
    >
      <form id="settings-form" onSubmit={(e) => void handleSave(e)} className="space-y-5 text-xs">
        <section className="space-y-3">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">
            {t('settings.general')}
          </h3>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-slate-600 dark:text-slate-400">
                {t('settings.language')}
              </label>
              <select
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="system">{t('settings.languageSystem')}</option>
                <option value="fa">{t('settings.languageFa')}</option>
                <option value="en">{t('settings.languageEn')}</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-slate-600 dark:text-slate-400">
                {t('settings.theme')}
              </label>
              <select
                value={theme}
                onChange={(e) => setTheme(e.target.value)}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="system">{t('settings.themeSystem')}</option>
                <option value="light">{t('settings.themeLight')}</option>
                <option value="dark">{t('settings.themeDark')}</option>
              </select>
            </div>
          </div>

          <label className="flex cursor-pointer items-center gap-2.5 text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={startOnLaunch}
              onChange={(e) => setStartOnLaunch(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-blue-600"
            />
            <span>{t('settings.startOnLaunch')}</span>
          </label>
        </section>

        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">
            {t('settings.routing')}
          </h3>

          <label className="flex cursor-pointer items-start gap-2.5 text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={blockQuic}
              onChange={(e) => setBlockQuic(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600"
            />
            <span>{t('settings.blockQuic')}</span>
          </label>

          <label className="flex cursor-pointer items-start gap-2.5 text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={failClosed}
              onChange={(e) => setFailClosed(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600"
            />
            <span>{t('settings.failClosed')}</span>
          </label>

          <label className="flex cursor-pointer items-start gap-2.5 text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={proxyLan}
              onChange={(e) => setProxyLan(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600"
            />
            <span>{t('settings.proxyLan')}</span>
          </label>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-slate-600 dark:text-slate-400">
                {t('settings.ipv6Policy')}
              </label>
              <select
                value={ipv6Policy}
                onChange={(e) => setIpv6Policy(e.target.value as Ipv6Policy)}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="redirect">{t('settings.ipv6Redirect')}</option>
                <option value="block">{t('settings.ipv6Block')}</option>
                <option value="direct">{t('settings.ipv6Direct')}</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-slate-600 dark:text-slate-400">
                {t('settings.domainMode')}
              </label>
              <select
                value={domainMode}
                onChange={(e) => setDomainMode(e.target.value as DomainMode)}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="auto">{t('settings.domainAuto')}</option>
                <option value="ip_only">{t('settings.domainIpOnly')}</option>
              </select>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-slate-600 dark:text-slate-400">
              {t('settings.testUrl')}
            </label>
            <input
              type="url"
              dir="ltr"
              value={testUrl}
              onChange={(e) => setTestUrl(e.target.value)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block text-slate-600 dark:text-slate-400">
              {t('settings.bypassCidrs')}
            </label>
            <textarea
              dir="ltr"
              rows={3}
              value={bypassText}
              onChange={(e) => setBypassText(e.target.value)}
              placeholder="10.0.0.0/8&#10;192.168.0.0/16"
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          <div className="flex items-start gap-2 rounded-xl bg-slate-100 px-3 py-2.5 text-[11px] text-slate-600 dark:bg-slate-800/80 dark:text-slate-300">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-500" />
            <span>{t('settings.udpNotice')}</span>
          </div>

          {configPath && (
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              <span className="font-medium">{t('settings.configPath')}: </span>
              <span dir="ltr" className="font-mono break-all">
                {configPath}
              </span>
            </div>
          )}

          {errorMsg && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
              {errorMsg}
            </div>
          )}
        </section>
      </form>
    </Modal>
  );
}
