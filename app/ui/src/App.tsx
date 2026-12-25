import { useCallback, useEffect, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { AddAppsDialog } from './components/AddAppsDialog';
import { AppChildrenModal } from './components/AppChildrenModal';
import { Banners } from './components/Banners';
import { CanvasView } from './components/CanvasView';
import { ConnectionsDrawer } from './components/ConnectionsDrawer';
import { DeleteProxyDialog } from './components/DeleteProxyDialog';
import { DnsDialog } from './components/DnsDialog';
import { HotspotDialog } from './components/HotspotDialog';
import { ListView } from './components/ListView';
import { Modal } from './components/Modal';
import { ProxyDialog } from './components/ProxyDialog';
import { SettingsDialog } from './components/SettingsDialog';
import { TopBar } from './components/TopBar';
import { useAppStore } from './store/useAppStore';
import type { DnsServer, Proxy } from './types';

export function App() {
  const { t } = useTranslation();
  const initialized = useAppStore((s) => s.initialized);
  const config = useAppStore((s) => s.config);
  const viewMode = useAppStore((s) => s.viewMode);
  const initialize = useAppStore((s) => s.initialize);
  const stopEngine = useAppStore((s) => s.stopEngine);
  const refreshChildTree = useAppStore((s) => s.refreshChildTree);

  const [addAppsOpen, setAddAppsOpen] = useState(false);
  const [proxyDialogOpen, setProxyDialogOpen] = useState(false);
  const [editingProxy, setEditingProxy] = useState<Proxy | null>(null);
  const [deletingProxy, setDeletingProxy] = useState<Proxy | null>(null);
  const [dnsDialogOpen, setDnsDialogOpen] = useState(false);
  const [editingDns, setEditingDns] = useState<DnsServer | null>(null);
  const [hotspotDialogOpen, setHotspotDialogOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [stopConfirmOpen, setStopConfirmOpen] = useState(false);
  const [childModalAppId, setChildModalAppId] = useState<string | null>(null);
  const [expandedListAppIds, setExpandedListAppIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    let cleanup: (() => void) | undefined;
    void initialize().then((unsub) => {
      cleanup = unsub;
    });
    return () => {
      cleanup?.();
    };
  }, [initialize]);

  const childModalApp =
    childModalAppId !== null
      ? (config?.apps.find((a) => a.id === childModalAppId) ?? null)
      : null;

  const hasExpandedListRows =
    viewMode === 'list' &&
    (config?.apps.some((app) => Boolean(expandedListAppIds[app.id])) ?? false);
  const shouldPollChildren = childModalApp !== null || hasExpandedListRows;

  useEffect(() => {
    if (!shouldPollChildren) return;
    void refreshChildTree();
    const timer = window.setInterval(() => {
      void refreshChildTree();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [shouldPollChildren, refreshChildTree]);

  const handleOpenChildrenModal = useCallback(
    (appId: string) => {
      setChildModalAppId(appId);
      void refreshChildTree();
    },
    [refreshChildTree],
  );

  const handleToggleExpandApp = useCallback(
    (appId: string) => {
      const willExpand = !expandedListAppIds[appId];
      setExpandedListAppIds((prev) => ({ ...prev, [appId]: !prev[appId] }));
      if (willExpand) {
        void refreshChildTree();
      }
    },
    [expandedListAppIds, refreshChildTree],
  );

  const handleOpenAddApps = useCallback(() => {
    setAddAppsOpen(true);
  }, []);

  const handleOpenAddProxy = useCallback(() => {
    setEditingProxy(null);
    setProxyDialogOpen(true);
  }, []);

  const handleEditProxy = useCallback((proxy: Proxy) => {
    setEditingProxy(proxy);
    setProxyDialogOpen(true);
  }, []);

  const handleDeleteProxy = useCallback((proxy: Proxy) => {
    setDeletingProxy(proxy);
  }, []);

  const handleOpenAddDns = useCallback(() => {
    setEditingDns(null);
    setDnsDialogOpen(true);
  }, []);

  const handleEditDns = useCallback((dns: DnsServer) => {
    setEditingDns(dns);
    setDnsDialogOpen(true);
  }, []);

  const handleOpenHotspot = useCallback(() => {
    setHotspotDialogOpen(true);
  }, []);

  if (!initialized) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-slate-50 text-slate-600 dark:bg-slate-950 dark:text-slate-300">
        <Loader2 className="h-6 w-6 animate-spin" />
      </div>
    );
  }

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <TopBar
        onOpenSettings={() => setSettingsOpen(true)}
        onRequestStop={() => setStopConfirmOpen(true)}
      />
      <Banners />

      {viewMode === 'canvas' ? (
        <CanvasView
          onOpenAddApps={handleOpenAddApps}
          onOpenAddProxy={handleOpenAddProxy}
          onEditProxy={handleEditProxy}
          onDeleteProxy={handleDeleteProxy}
          onOpenChildren={handleOpenChildrenModal}
          onOpenAddDns={handleOpenAddDns}
          onEditDns={handleEditDns}
          onOpenHotspot={handleOpenHotspot}
        />
      ) : (
        <ListView
          expandedAppIds={expandedListAppIds}
          onToggleExpandApp={handleToggleExpandApp}
          onOpenAddApps={handleOpenAddApps}
          onOpenAddProxy={handleOpenAddProxy}
          onEditProxy={handleEditProxy}
          onDeleteProxy={handleDeleteProxy}
          onOpenAddDns={handleOpenAddDns}
          onEditDns={handleEditDns}
          onOpenHotspot={handleOpenHotspot}
        />
      )}

      <ConnectionsDrawer />

      <AddAppsDialog open={addAppsOpen} onClose={() => setAddAppsOpen(false)} />

      <AppChildrenModal app={childModalApp} onClose={() => setChildModalAppId(null)} />

      <ProxyDialog
        open={proxyDialogOpen}
        editingProxy={editingProxy}
        onClose={() => {
          setProxyDialogOpen(false);
          setEditingProxy(null);
        }}
      />

      <DeleteProxyDialog proxy={deletingProxy} onClose={() => setDeletingProxy(null)} />

      <DnsDialog
        open={dnsDialogOpen}
        editingDns={editingDns}
        onClose={() => {
          setDnsDialogOpen(false);
          setEditingDns(null);
        }}
      />

      <HotspotDialog open={hotspotDialogOpen} onClose={() => setHotspotDialogOpen(false)} />

      <SettingsDialog open={settingsOpen} onClose={() => setSettingsOpen(false)} />

      <Modal
        open={stopConfirmOpen}
        onClose={() => setStopConfirmOpen(false)}
        title={t('stopConfirm.title')}
        maxWidthClass="max-w-md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setStopConfirmOpen(false)}
              className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {t('actions.cancel')}
            </button>
            <button
              type="button"
              onClick={() => {
                setStopConfirmOpen(false);
                void stopEngine();
              }}
              className="rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700"
            >
              {t('actions.confirmStop')}
            </button>
          </>
        }
      >
        <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
          {t('stopConfirm.message')}
        </p>
      </Modal>
    </div>
  );
}

export default App;
