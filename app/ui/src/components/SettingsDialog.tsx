import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowUpCircle,
  CheckCircle2,
  Download,
  FolderOpen,
  Info,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAppStore } from '../store/useAppStore';
import type {
  Config,
  DomainMode,
  Ipv6Policy,
  Target,
} from '../types';
import { formatBytes, formatCommandError } from '../utils/format';
import { Modal } from './Modal';
import { TargetSelect } from './TargetSelect';

interface SettingsDialogProps {
  open: boolean;
  onClose: () => void;
}

const HEALTH_CHECK_PRESETS = [0, 30, 60, 300] as const;

type FeedbackNotice = {
  kind: 'success' | 'error';
  text: string;
};

export function SettingsDialog({ open, onClose }: SettingsDialogProps) {
  const { t } = useTranslation();
  const config = useAppStore((s) => s.config);
  const appVersion = useAppStore((s) => s.appVersion);
  const serviceConnected = useAppStore((s) => s.serviceConnected);
  const elevated = useAppStore((s) => s.elevated);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const configPath = useAppStore((s) => s.configPath);
  const logsDir = useAppStore((s) => s.logsDir);
  const autostartEnabled = useAppStore((s) => s.autostartEnabled);
  const updateSettings = useAppStore((s) => s.updateSettings);
  const setAutostartEnabled = useAppStore((s) => s.setAutostartEnabled);
  const openLogsFolder = useAppStore((s) => s.openLogsFolder);
  const exportConfigDialog = useAppStore((s) => s.exportConfigDialog);
  const importConfigDialog = useAppStore((s) => s.importConfigDialog);
  const updateInfo = useAppStore((s) => s.updateInfo);
  const checkingUpdate = useAppStore((s) => s.checkingUpdate);
  const installingUpdate = useAppStore((s) => s.installingUpdate);
  const updateProgress = useAppStore((s) => s.updateProgress);
  const updateError = useAppStore((s) => s.updateError);
  const checkForUpdate = useAppStore((s) => s.checkForUpdate);
  const installUpdate = useAppStore((s) => s.installUpdate);

  const [language, setLanguage] = useState('system');
  const [theme, setTheme] = useState('system');
  const [startOnLaunch, setStartOnLaunch] = useState(false);
  const [minimizeToTray, setMinimizeToTray] = useState(true);
  const [autoCheckUpdates, setAutoCheckUpdates] = useState(true);
  const [healthCheckInterval, setHealthCheckInterval] = useState(60);
  const [defaultTarget, setDefaultTarget] = useState<Target>({ type: 'direct' });
  const [proxyLan, setProxyLan] = useState(false);
  const [blockQuic, setBlockQuic] = useState(true);
  const [failClosed, setFailClosed] = useState(true);
  const [ipv6Policy, setIpv6Policy] = useState<Ipv6Policy>('redirect');
  const [domainMode, setDomainMode] = useState<DomainMode>('auto');
  const [testUrl, setTestUrl] = useState('');
  const [bypassText, setBypassText] = useState('');

  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const [autostartError, setAutostartError] = useState<string | null>(null);
  const [backupBusy, setBackupBusy] = useState<'export' | 'import' | 'logs' | null>(null);
  const [backupNotice, setBackupNotice] = useState<FeedbackNotice | null>(null);
  const wasOpenRef = useRef(false);

  const syncDraftFromConfig = useCallback((cfg: Config) => {
    const s = cfg.settings;
    setLanguage(s.language);
    setTheme(s.theme);
    setStartOnLaunch(s.start_engine_on_launch);
    setMinimizeToTray(s.minimize_to_tray ?? true);
    setAutoCheckUpdates(s.auto_check_updates ?? true);
    setHealthCheckInterval(s.health_check_interval_secs ?? 60);
    setDefaultTarget(s.default_target ?? { type: 'direct' });
    setProxyLan(s.proxy_lan);
    setBlockQuic(s.block_quic_for_proxied);
    setFailClosed(s.fail_closed);
    setIpv6Policy(s.ipv6_policy_for_proxied);
    setDomainMode(s.domain_mode);
    setTestUrl(s.test_url);
    setBypassText(s.bypass_cidrs.join('\n'));
  }, []);

  useEffect(() => {
    const wasOpen = wasOpenRef.current;
    wasOpenRef.current = open;
    if (!open || wasOpen) return;

    setErrorMsg(null);
    setAutostartError(null);
    setBackupNotice(null);
    if (config) {
      syncDraftFromConfig(config);
    }
  }, [open, config, syncDraftFromConfig]);

  const handleToggleAutostart = async (next: boolean) => {
    setAutostartBusy(true);
    setAutostartError(null);
    try {
      await setAutostartEnabled(next);
    } catch (err) {
      setAutostartError(formatCommandError(err, t));
    } finally {
      setAutostartBusy(false);
    }
  };

  const handleExport = async () => {
    setBackupBusy('export');
    setBackupNotice(null);
    try {
      const exported = await exportConfigDialog();
      if (exported) {
        setBackupNotice({ kind: 'success', text: t('settings.exportSuccess') });
      }
    } catch (err) {
      setBackupNotice({ kind: 'error', text: formatCommandError(err, t) });
    } finally {
      setBackupBusy(null);
    }
  };

  const handleImport = async () => {
    setBackupBusy('import');
    setBackupNotice(null);
    try {
      const imported = await importConfigDialog();
      if (imported) {
        syncDraftFromConfig(imported);
        setBackupNotice({ kind: 'success', text: t('settings.importSuccess') });
      }
    } catch (err) {
      setBackupNotice({ kind: 'error', text: formatCommandError(err, t) });
    } finally {
      setBackupBusy(null);
    }
  };

  const handleOpenLogs = async () => {
    setBackupBusy('logs');
    setBackupNotice(null);
    try {
      await openLogsFolder();
    } catch (err) {
      setBackupNotice({ kind: 'error', text: formatCommandError(err, t) });
    } finally {
      setBackupBusy(null);
    }
  };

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
        minimize_to_tray: minimizeToTray,
        auto_check_updates: autoCheckUpdates,
        health_check_interval_secs: healthCheckInterval,
        default_target: defaultTarget,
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
      setErrorMsg(formatCommandError(err, t));
    } finally {
      setSaving(false);
    }
  };

  const isCustomHealthInterval = !(HEALTH_CHECK_PRESETS as readonly number[]).includes(
    healthCheckInterval,
  );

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
        {/* General */}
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

          <div className="space-y-2 pt-1">
            <div>
              <label className="flex cursor-pointer items-center gap-2.5 text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={autostartEnabled}
                  disabled={autostartBusy}
                  onChange={(e) => void handleToggleAutostart(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-blue-600 disabled:opacity-50"
                />
                <span>{t('settings.autostartWithWindows')}</span>
                {autostartBusy && <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-600" />}
              </label>
              <p className="mt-1 text-[11px] text-slate-500 ltr:pl-6 rtl:pr-6 dark:text-slate-400">
                {t('settings.autostartAdminHint')}
              </p>
              {autostartError && (
                <div
                  role="alert"
                  className="mt-1.5 flex items-start gap-1.5 rounded-xl border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{autostartError}</span>
                </div>
              )}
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

            <label className="flex cursor-pointer items-center gap-2.5 text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={minimizeToTray}
                onChange={(e) => setMinimizeToTray(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600"
              />
              <span>{t('settings.minimizeToTray')}</span>
            </label>

            <label className="flex cursor-pointer items-center gap-2.5 text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={autoCheckUpdates}
                onChange={(e) => setAutoCheckUpdates(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600"
              />
              <span>{t('settings.autoCheckUpdates')}</span>
            </label>
          </div>
        </section>

        {/* Updates */}
        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h3 className="font-semibold text-slate-900 dark:text-slate-100">
                {t('updates.sectionTitle')}
              </h3>
              <span
                dir="ltr"
                className="rounded-md bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300"
              >
                v{appVersion}
              </span>
            </div>
            <span className="inline-flex items-center gap-1 rounded-lg bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              <span>
                {updateInfo
                  ? updateInfo.silent_supported
                    ? t('updates.modeSilentBadge')
                    : t('updates.modeUacBadge')
                  : serviceConnected || elevated
                    ? t('updates.modeSilentBadge')
                    : t('updates.modeUacBadge')}
              </span>
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={checkingUpdate || installingUpdate}
              onClick={() => void checkForUpdate(false).catch(() => {})}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {checkingUpdate ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              <span>
                {checkingUpdate ? t('updates.checkingBtn') : t('updates.checkNowBtn')}
              </span>
            </button>

            {updateInfo?.available && (
              <button
                type="button"
                disabled={installingUpdate}
                onClick={() => void installUpdate().catch(() => {})}
                className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-blue-700 disabled:opacity-50"
              >
                {installingUpdate ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <ArrowUpCircle className="h-3.5 w-3.5" />
                )}
                <span>
                  {installingUpdate
                    ? t('updates.installingBtn')
                    : t('updates.installVersionBtn', {
                        version: updateInfo.latest_version ?? '',
                      })}
                </span>
              </button>
            )}
          </div>

          {installingUpdate && updateProgress && (
            <div className="space-y-1.5 rounded-xl border border-blue-200 bg-blue-50/80 px-3 py-2 text-[11px] text-blue-900 dark:border-blue-900 dark:bg-blue-950/50 dark:text-blue-200">
              <div className="font-medium">
                {updateProgress.phase === 'downloading'
                  ? updateProgress.total_bytes && updateProgress.total_bytes > 0
                    ? t('updates.phaseDownloadingPct', {
                        pct: Math.min(
                          100,
                          Math.round(
                            (updateProgress.downloaded_bytes / updateProgress.total_bytes) * 100,
                          ),
                        ),
                        downloaded: formatBytes(updateProgress.downloaded_bytes),
                        total: formatBytes(updateProgress.total_bytes),
                      })
                    : t('updates.phaseDownloadingBytes', {
                        downloaded: formatBytes(updateProgress.downloaded_bytes),
                      })
                  : updateProgress.phase === 'verifying'
                    ? t('updates.phaseVerifying')
                    : updateProgress.phase === 'staging'
                      ? t('updates.phaseStaging')
                      : updateProgress.phase === 'launching_installer'
                        ? t('updates.phaseLaunching')
                        : t('updates.phaseChecking')}
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-blue-200/80 dark:bg-blue-900/80">
                <div
                  className={`h-full rounded-full bg-blue-600 transition-all duration-200 dark:bg-blue-400 ${
                    updateProgress.phase === 'downloading' && !updateProgress.total_bytes
                      ? 'w-1/3 animate-pulse'
                      : ''
                  }`}
                  style={
                    updateProgress.phase === 'downloading' &&
                    updateProgress.total_bytes &&
                    updateProgress.total_bytes > 0
                      ? {
                          width: `${Math.min(
                            100,
                            Math.round(
                              (updateProgress.downloaded_bytes / updateProgress.total_bytes) * 100,
                            ),
                          )}%`,
                        }
                      : updateProgress.phase !== 'checking' && updateProgress.phase !== 'downloading'
                        ? { width: '100%' }
                        : undefined
                  }
                />
              </div>
            </div>
          )}

          {updateInfo && !installingUpdate && (
            <div
              role="status"
              className={`rounded-xl border px-3 py-2 text-[11px] ${
                updateInfo.available
                  ? 'border-blue-200 bg-blue-50 text-blue-900 dark:border-blue-900 dark:bg-blue-950/50 dark:text-blue-200'
                  : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300'
              }`}
            >
              {updateInfo.available ? (
                <div className="space-y-1">
                  <div className="font-semibold">
                    {t('updates.availableStatus', {
                      version: updateInfo.latest_version ?? '',
                    })}
                  </div>
                  {updateInfo.notes && (
                    <div className="whitespace-pre-line opacity-90">{updateInfo.notes}</div>
                  )}
                </div>
              ) : (
                <div className="flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  <span>
                    {t('updates.upToDateStatus', {
                      version: updateInfo.current_version,
                    })}
                  </span>
                </div>
              )}
            </div>
          )}

          {updateError && !installingUpdate && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300"
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{formatCommandError(updateError, t)}</span>
            </div>
          )}
        </section>

        {/* Routing & Protection */}
        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">
            {t('settings.routing')}
          </h3>

          <div>
            <label className="mb-1 block text-slate-600 dark:text-slate-400">
              {t('settings.defaultTarget')}
            </label>
            <TargetSelect
              ariaLabel={t('settings.defaultTarget')}
              value={defaultTarget}
              proxies={config?.proxies ?? []}
              proxyHealth={proxyHealth}
              onChange={setDefaultTarget}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              {t('settings.defaultTargetHint')}
            </p>
          </div>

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

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-slate-600 dark:text-slate-400">
                {t('settings.healthCheckInterval')}
              </label>
              <select
                value={healthCheckInterval}
                onChange={(e) => setHealthCheckInterval(Number(e.target.value))}
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value={0}>{t('settings.healthCheckOff')}</option>
                <option value={30}>{t('settings.healthCheck30s')}</option>
                <option value={60}>{t('settings.healthCheck60s')}</option>
                <option value={300}>{t('settings.healthCheck300s')}</option>
                {isCustomHealthInterval && (
                  <option value={healthCheckInterval}>
                    {t('settings.healthCheckCustom', { secs: healthCheckInterval })}
                  </option>
                )}
              </select>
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
        </section>

        {/* Backup & Logs */}
        <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <h3 className="font-semibold text-slate-900 dark:text-slate-100">
            {t('settings.backupAndLogs')}
          </h3>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={backupBusy !== null}
              onClick={() => void handleExport()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {backupBusy === 'export' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Download className="h-3.5 w-3.5" />
              )}
              <span>{t('settings.exportConfig')}</span>
            </button>

            <button
              type="button"
              disabled={backupBusy !== null}
              onClick={() => void handleImport()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {backupBusy === 'import' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Upload className="h-3.5 w-3.5" />
              )}
              <span>{t('settings.importConfig')}</span>
            </button>

            <button
              type="button"
              disabled={backupBusy !== null}
              onClick={() => void handleOpenLogs()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {backupBusy === 'logs' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <FolderOpen className="h-3.5 w-3.5" />
              )}
              <span>{t('settings.openLogsFolder')}</span>
            </button>
          </div>

          {backupNotice && (
            <div
              role={backupNotice.kind === 'error' ? 'alert' : 'status'}
              className={`flex items-start gap-2 rounded-xl border px-3 py-2 text-[11px] ${
                backupNotice.kind === 'success'
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300'
                  : 'border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300'
              }`}
            >
              {backupNotice.kind === 'success' ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              ) : (
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              )}
              <span>{backupNotice.text}</span>
            </div>
          )}

          <div className="space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
            {configPath && (
              <div>
                <span className="font-medium">{t('settings.configPath')}: </span>
                <span dir="ltr" className="break-all font-mono">
                  {configPath}
                </span>
              </div>
            )}
            {logsDir && (
              <div>
                <span className="font-medium">{t('settings.logsDir')}: </span>
                <span dir="ltr" className="break-all font-mono">
                  {logsDir}
                </span>
              </div>
            )}
          </div>
        </section>

        {errorMsg && (
          <div
            role="alert"
            className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300"
          >
            {errorMsg}
          </div>
        )}
      </form>
    </Modal>
  );
}
