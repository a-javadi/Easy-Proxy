import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type Node,
  type NodeProps,
  type NodeTypes,
  type OnNodeDrag,
} from '@xyflow/react';
import {
  AlertTriangle,
  AppWindow,
  ArrowRight,
  Ban,
  Cable,
  Cpu,
  GitFork,
  Globe,
  Layers,
  LayoutGrid,
  ListTree,
  Loader2,
  Network,
  Pencil,
  Plus,
  Radio,
  RefreshCw,
  Route,
  Search,
  Server,
  Shield,
  Trash2,
  Wifi,
  X,
  Zap,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { getNormalizedExeKey, useAppStore } from '../store/useAppStore';
import type {
  AppEntry,
  NetworkAdapterInfo,
  NetworkAdapterKind,
  Proxy,
  ProxyHealth,
  Target,
} from '../types';
import { ProxyHealthBadge } from './ProxyHealthBadge';

const DEFAULT_RULE_NODE_ID = 'default:rule';
const TARGET_DIRECT_NODE_ID = 'target:direct';
const TARGET_BLOCK_NODE_ID = 'target:block';
const HOTSPOT_NODE_ID = 'hotspot:ap';
const HOTSPOT_CLIENTS_NODE_ID = 'hotspot:clients';

function proxyNodeId(proxyId: string): string {
  return `target:proxy:${proxyId}`;
}

function adapterNodeId(adapterId: string): string {
  return `target:adapter:${adapterId}`;
}

function appNodeId(appId: string): string {
  return `app:${appId}`;
}

function targetToNodeId(target: Target): string {
  if (target.type === 'direct') return TARGET_DIRECT_NODE_ID;
  if (target.type === 'block') return TARGET_BLOCK_NODE_ID;
  if (target.type === 'adapter') return adapterNodeId(target.adapter_id);
  return proxyNodeId(target.proxy_id);
}

function nodeIdToTarget(nodeId: string): Target | null {
  if (nodeId === TARGET_DIRECT_NODE_ID) return { type: 'direct' };
  if (nodeId === TARGET_BLOCK_NODE_ID) return { type: 'block' };
  if (nodeId.startsWith('target:proxy:')) {
    return { type: 'proxy', proxy_id: nodeId.slice('target:proxy:'.length) };
  }
  if (nodeId.startsWith('target:adapter:')) {
    return { type: 'adapter', adapter_id: nodeId.slice('target:adapter:'.length) };
  }
  return null;
}

function buildRouteEdge(opts: {
  id: string;
  source: string;
  target: Target;
  running: boolean;
  recentlyActive: boolean;
}): Edge {
  const { id, source, target, running, recentlyActive } = opts;
  const isDirect = target.type === 'direct';
  const isBlock = target.type === 'block';
  const isProxy = target.type === 'proxy';
  const isAdapter = target.type === 'adapter';
  const stroke = isDirect
    ? '#0284c7'
    : isBlock
      ? '#e11d48'
      : isAdapter
        ? '#0d9488'
        : '#2563eb';
  return {
    id,
    source,
    target: targetToNodeId(target),
    type: 'default',
    deletable: !isDirect,
    animated: running && (isProxy || isAdapter || recentlyActive),
    style: {
      stroke,
      strokeWidth: recentlyActive ? 3 : 2.25,
    },
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color: stroke,
      width: 18,
      height: 18,
    },
  };
}

function buildProxyAdapterEdge(opts: {
  proxyId: string;
  adapterId: string;
  running: boolean;
}): Edge {
  const { proxyId, adapterId, running } = opts;
  return {
    id: `edge:proxy-adapter:${proxyId}:${adapterId}`,
    source: proxyNodeId(proxyId),
    sourceHandle: 'adapter-out',
    target: adapterNodeId(adapterId),
    type: 'default',
    deletable: true,
    animated: running,
    style: {
      stroke: '#0d9488',
      strokeWidth: 2,
      strokeDasharray: '6 4',
    },
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color: '#0d9488',
      width: 16,
      height: 16,
    },
  };
}

function buildProxyChainEdge(opts: {
  proxyId: string;
  upstreamProxyId: string;
  running: boolean;
}): Edge {
  const { proxyId, upstreamProxyId, running } = opts;
  return {
    id: `edge:proxy-chain:${proxyId}:${upstreamProxyId}`,
    source: proxyNodeId(proxyId),
    sourceHandle: 'adapter-out',
    target: proxyNodeId(upstreamProxyId),
    type: 'default',
    deletable: true,
    animated: running,
    style: {
      stroke: '#4f46e5',
      strokeWidth: 2.25,
      strokeDasharray: '6 3',
    },
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color: '#4f46e5',
      width: 16,
      height: 16,
    },
  };
}

interface AppNodeData extends Record<string, unknown> {
  app: AppEntry;
  icon: string | null | undefined;
  loopGuarded: boolean;
  highlighted: boolean;
  overrideCount: number;
  liveChildCount: number;
  observedChildCount: number;
  uiDir: 'rtl' | 'ltr';
  onToggleChildren: (appId: string, next: boolean) => void;
  onOpenChildren: (appId: string) => void;
  onRemove: (appId: string) => void;
}

interface ProxyNodeData extends Record<string, unknown> {
  proxy: Proxy;
  health?: ProxyHealth;
  testing: boolean;
  connectedCount: number;
  isDefault: boolean;
  adapterName: string | null;
  adapterOnline: boolean;
  upstreamProxyName: string | null;
  uiDir: 'rtl' | 'ltr';
  onTest: (id: string) => void;
  onEdit: (proxy: Proxy) => void;
  onDelete: (proxy: Proxy) => void;
}

interface AdapterNodeData extends Record<string, unknown> {
  adapter: NetworkAdapterInfo;
  connectedCount: number;
  isDefault: boolean;
  isMissing: boolean;
  uiDir: 'rtl' | 'ltr';
}

interface DefaultRuleNodeData extends Record<string, unknown> {
  uiDir: 'rtl' | 'ltr';
}

interface SpecialNodeData extends Record<string, unknown> {
  kind: 'direct' | 'block';
  connectedCount: number;
  isDefault: boolean;
  uiDir: 'rtl' | 'ltr';
}

interface DnsNodeData extends Record<string, unknown> {
  dns: import('../types').DnsServer;
  uiDir: 'rtl' | 'ltr';
  onEdit: (dns: import('../types').DnsServer) => void;
}

interface HotspotNodeData extends Record<string, unknown> {
  status: import('../types').HotspotStatus | null;
  ssid: string;
  sourceAdapterName: string | null;
  uiDir: 'rtl' | 'ltr';
  onOpenHotspot: () => void;
}

interface HotspotClientsNodeData extends Record<string, unknown> {
  active: boolean;
  clientCount: number;
  uiDir: 'rtl' | 'ltr';
  onOpenHotspot: () => void;
}

type AppFlowNode = Node<AppNodeData, 'appNode'>;
type DefaultRuleFlowNode = Node<DefaultRuleNodeData, 'defaultRuleNode'>;
type ProxyFlowNode = Node<ProxyNodeData, 'proxyNode'>;
type AdapterFlowNode = Node<AdapterNodeData, 'adapterNode'>;
type SpecialFlowNode = Node<SpecialNodeData, 'specialNode'>;
type DnsFlowNode = Node<DnsNodeData, 'dnsNode'>;
type HotspotFlowNode = Node<HotspotNodeData, 'hotspotNode'>;
type HotspotClientsFlowNode = Node<HotspotClientsNodeData, 'hotspotClientsNode'>;
type RouteNode =
  | AppFlowNode
  | DefaultRuleFlowNode
  | ProxyFlowNode
  | AdapterFlowNode
  | SpecialFlowNode
  | DnsFlowNode
  | HotspotFlowNode
  | HotspotClientsFlowNode;

function AppNodeCard({ data }: NodeProps<AppFlowNode>) {
  const { t } = useTranslation();
  const {
    app,
    icon,
    loopGuarded,
    highlighted,
    overrideCount,
    liveChildCount,
    observedChildCount,
    uiDir,
    onToggleChildren,
    onOpenChildren,
    onRemove,
  } = data;

  const treeTitle =
    overrideCount > 0 || liveChildCount > 0 || observedChildCount > 0
      ? t('canvas.childTreeTooltipCounts', {
          overrides: overrideCount,
          live: liveChildCount,
          observed: observedChildCount,
        })
      : t('canvas.childTreeTooltip');

  return (
    <div
      dir={uiDir}
      className={`group relative w-[256px] rounded-2xl border bg-white px-3.5 py-3 transition dark:bg-slate-900 ${
        highlighted
          ? 'border-blue-500 shadow-lg shadow-blue-500/20 ring-2 ring-blue-500/80 ring-offset-2 ring-offset-slate-50 dark:border-blue-400 dark:ring-blue-400 dark:ring-offset-slate-950'
          : 'border-slate-200 shadow-sm hover:border-blue-300 hover:shadow-md dark:border-slate-700/80 dark:hover:border-blue-700'
      }`}
    >
      <div className="flex items-start gap-2.5">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center overflow-hidden rounded-xl bg-slate-100 ring-1 ring-slate-200/80 dark:bg-slate-800 dark:ring-slate-700">
          {icon ? (
            <img src={icon} alt="" className="h-6 w-6 object-contain" />
          ) : (
            <AppWindow className="h-4.5 w-4.5 text-slate-500 dark:text-slate-400" />
          )}
        </div>

        <div className="min-w-0 flex-1">
          <div
            className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100"
            title={app.display_name}
          >
            {app.display_name}
          </div>
          <div
            dir="ltr"
            className="truncate text-[11px] text-slate-500 dark:text-slate-400"
            title={app.exe_path}
          >
            {app.exe_path.split(/[\\/]/).pop()}
          </div>
        </div>

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onRemove(app.id);
          }}
          title={t('actions.delete')}
          aria-label={t('actions.delete')}
          className="nodrag rounded-lg p-1 text-slate-400 opacity-0 transition hover:bg-rose-50 hover:text-rose-600 group-hover:opacity-100 focus:opacity-100 dark:hover:bg-rose-950/60 dark:hover:text-rose-400"
        >
          <Trash2 className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="mt-2.5 flex flex-wrap items-center justify-between gap-1.5 border-t border-slate-100 pt-2 dark:border-slate-800">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onToggleChildren(app.id, !app.include_children);
            }}
            title={t('canvas.includeChildren')}
            className={`nodrag inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-[11px] font-medium transition ${
              app.include_children
                ? 'bg-blue-50 text-blue-700 ring-1 ring-blue-200/80 dark:bg-blue-950/50 dark:text-blue-300 dark:ring-blue-900'
                : 'bg-slate-100 text-slate-500 hover:bg-slate-200/70 dark:bg-slate-800 dark:text-slate-400'
            }`}
          >
            <GitFork className="h-3 w-3" />
            <span>{t('canvas.childrenShort')}</span>
          </button>

          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onOpenChildren(app.id);
            }}
            title={treeTitle}
            aria-label={treeTitle}
            className="nodrag inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-600 transition hover:border-indigo-300 hover:bg-indigo-50/70 hover:text-indigo-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:border-indigo-700 dark:hover:bg-indigo-950/50 dark:hover:text-indigo-300"
          >
            <ListTree className="h-3 w-3" />
            <span>{t('canvas.childTreeBtn')}</span>
            {overrideCount > 0 && (
              <span className="rounded-full bg-indigo-100 px-1.5 py-0 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                {overrideCount}
              </span>
            )}
            {liveChildCount > 0 && (
              <span className="inline-flex items-center gap-0.5 rounded-full bg-emerald-100 px-1.5 py-0 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                <span>{liveChildCount}</span>
              </span>
            )}
          </button>
        </div>

        {loopGuarded && (
          <span
            title={t('canvas.loopGuardTooltip')}
            className="inline-flex items-center gap-1 rounded-lg bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 ring-1 ring-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:ring-amber-900"
          >
            <AlertTriangle className="h-3 w-3" />
            <span>{t('canvas.loopGuardBadge')}</span>
          </span>
        )}
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-blue-600 dark:!border-slate-900"
      />
    </div>
  );
}

function DefaultRuleNodeCard({ data }: NodeProps<DefaultRuleFlowNode>) {
  const { t } = useTranslation();

  return (
    <div
      dir={data.uiDir}
      className="relative w-[256px] rounded-2xl border-2 border-dashed border-indigo-300/90 bg-gradient-to-br from-indigo-50/80 to-white px-3.5 py-3 shadow-sm dark:border-indigo-700/80 dark:from-indigo-950/35 dark:to-slate-900"
    >
      <div className="flex items-start gap-2.5">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-indigo-100 text-indigo-700 ring-1 ring-indigo-200/80 dark:bg-indigo-950 dark:text-indigo-300 dark:ring-indigo-800">
          <Layers className="h-4.5 w-4.5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
            <span className="text-sm font-semibold leading-tight text-slate-900 dark:text-slate-100">
              {t('canvas.defaultRuleTitle')}
            </span>
            <span className="shrink-0 rounded-full bg-indigo-100 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
              {t('canvas.defaultBadge')}
            </span>
          </div>
          <div className="mt-0.5 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
            {t('canvas.defaultRuleSubtitle')}
          </div>
        </div>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-indigo-600 dark:!border-slate-900"
      />
    </div>
  );
}

function ProxyNodeCard({ data }: NodeProps<ProxyFlowNode>) {
  const { t } = useTranslation();
  const {
    proxy,
    health,
    testing,
    connectedCount,
    isDefault,
    adapterName,
    adapterOnline,
    upstreamProxyName,
    uiDir,
    onTest,
    onEdit,
    onDelete,
  } = data;

  return (
    <div
      dir={uiDir}
      className="relative w-[276px] rounded-2xl border border-slate-200 bg-white px-3.5 py-3 shadow-sm transition hover:border-indigo-300 hover:shadow-md dark:border-slate-700/80 dark:bg-slate-900 dark:hover:border-indigo-700"
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-indigo-600 dark:!border-slate-900"
      />
      <Handle
        type="source"
        position={Position.Right}
        id="adapter-out"
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-teal-600 dark:!border-slate-900"
      />

      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600 dark:bg-indigo-950/60 dark:text-indigo-400">
            <Server className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                {proxy.name}
              </span>
              {isDefault && (
                <span className="shrink-0 rounded-full bg-blue-100 px-1.5 py-0.5 text-[10px] font-semibold text-blue-700 dark:bg-blue-950 dark:text-blue-300">
                  {t('canvas.defaultBadge')}
                </span>
              )}
              {connectedCount > 0 && (
                <span className="rounded-full bg-indigo-100 px-1.5 py-0.2 text-[10px] font-semibold text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                  {connectedCount}
                </span>
              )}
            </div>
            <div
              dir="ltr"
              className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
            >
              {proxy.kind.toUpperCase()} · {proxy.host}:{proxy.port}
            </div>
          </div>
        </div>

        <div className="nodrag flex items-center gap-0.5">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onEdit(proxy);
            }}
            title={t('actions.edit')}
            aria-label={t('actions.edit')}
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <Pencil className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onDelete(proxy);
            }}
            title={t('actions.delete')}
            aria-label={t('actions.delete')}
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-50 hover:text-rose-600 dark:hover:bg-rose-950/60 dark:hover:text-rose-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {upstreamProxyName ? (
        <div className="mt-2 flex items-center gap-1.5 rounded-lg bg-indigo-50/80 px-2 py-1 text-[11px] font-medium text-indigo-800 dark:bg-indigo-950/40 dark:text-indigo-300">
          <ArrowRight className="h-3 w-3 shrink-0" />
          <span className="truncate">
            {t('proxyDialog.viaProxyPrefix')} {upstreamProxyName}
          </span>
        </div>
      ) : (
        adapterName && (
          <div className="mt-2 flex items-center gap-1.5 rounded-lg bg-teal-50/80 px-2 py-1 text-[11px] font-medium text-teal-800 dark:bg-teal-950/40 dark:text-teal-300">
            <span
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                adapterOnline ? 'bg-emerald-500' : 'bg-amber-500'
              }`}
            />
            <Network className="h-3 w-3 shrink-0" />
            <span className="truncate">
              {t('adapters.viaAdapterPrefix')} {adapterName}
            </span>
          </div>
        )
      )}

      <div className="mt-2.5 flex items-center justify-between border-t border-slate-100 pt-2 dark:border-slate-800">
        <ProxyHealthBadge health={health} testing={testing} />
        <button
          type="button"
          disabled={testing}
          onClick={(e) => {
            e.stopPropagation();
            onTest(proxy.id);
          }}
          className="nodrag inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <Zap className="h-3 w-3" />
          <span>{t('actions.test')}</span>
        </button>
      </div>
    </div>
  );
}

function AdapterKindIcon({ kind, className }: { kind: NetworkAdapterKind; className?: string }) {
  switch (kind) {
    case 'wifi':
      return <Wifi className={className} />;
    case 'ethernet':
      return <Cable className={className} />;
    case 'tunnel':
      return <Shield className={className} />;
    case 'virtual':
      return <Cpu className={className} />;
    default:
      return <Network className={className} />;
  }
}

function AdapterNodeCard({ data }: NodeProps<AdapterFlowNode>) {
  const { t } = useTranslation();
  const { adapter, connectedCount, isDefault, isMissing, uiDir } = data;
  const primaryIp = adapter.ipv4_addrs[0] ?? adapter.ipv6_addrs[0] ?? null;

  return (
    <div
      dir={uiDir}
      className={`relative w-[276px] rounded-2xl border px-3.5 py-3 shadow-sm transition ${
        isMissing
          ? 'border-rose-300 bg-rose-50/70 dark:border-rose-900/70 dark:bg-rose-950/30'
          : adapter.is_up
            ? 'border-teal-200 bg-white hover:border-teal-400 hover:shadow-md dark:border-teal-900/70 dark:bg-slate-900 dark:hover:border-teal-700'
            : 'border-amber-200/80 bg-amber-50/40 opacity-85 dark:border-amber-900/50 dark:bg-slate-900/70'
      }`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-teal-600 dark:!border-slate-900"
      />
      <Handle
        type="source"
        position={Position.Right}
        id="adapter-share-out"
        className="!h-3 !w-3 !border-2 !border-white !bg-violet-600 dark:!border-slate-900"
      />

      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-xl ${
              isMissing
                ? 'bg-rose-100 text-rose-600 dark:bg-rose-900/60 dark:text-rose-300'
                : adapter.is_up
                  ? 'bg-teal-50 text-teal-600 dark:bg-teal-950/70 dark:text-teal-400'
                  : 'bg-slate-100 text-slate-400 dark:bg-slate-800 dark:text-slate-500'
            }`}
          >
            <AdapterKindIcon kind={adapter.kind} className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                {adapter.name}
              </span>
              {isDefault && (
                <span className="shrink-0 rounded-full bg-teal-100 px-1.5 py-0.5 text-[10px] font-semibold text-teal-700 dark:bg-teal-950 dark:text-teal-300">
                  {t('canvas.defaultBadge')}
                </span>
              )}
              {connectedCount > 0 && (
                <span className="rounded-full bg-teal-100 px-1.5 py-0.2 text-[10px] font-semibold text-teal-700 dark:bg-teal-950 dark:text-teal-300">
                  {connectedCount}
                </span>
              )}
            </div>
            <div
              className="truncate text-[11px] text-slate-500 dark:text-slate-400"
              title={adapter.description}
            >
              {isMissing ? t('adapters.missingTitle') : adapter.description || t(`adapters.kind.${adapter.kind}`)}
            </div>
          </div>
        </div>

        <span
          className={`inline-flex shrink-0 items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
            adapter.is_up
              ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
              : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
          }`}
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              adapter.is_up ? 'bg-emerald-500' : 'bg-slate-400'
            }`}
          />
          {adapter.is_up ? t('adapters.online') : t('adapters.offline')}
        </span>
      </div>

      <div className="mt-2 flex items-center justify-between gap-2 border-t border-slate-100 pt-2 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
        <span dir="ltr" className="truncate font-mono">
          {primaryIp ?? '—'}
          {adapter.gateways[0] ? ` · gw ${adapter.gateways[0]}` : ''}
        </span>
        <span className="shrink-0 text-[10px] font-medium uppercase tracking-wide text-slate-400">
          {t(`adapters.kind.${adapter.kind}`)}
        </span>
      </div>
    </div>
  );
}

function SpecialNodeCard({ data }: NodeProps<SpecialFlowNode>) {
  const { t } = useTranslation();
  const isBlock = data.kind === 'block';

  return (
    <div
      dir={data.uiDir}
      title={isBlock ? undefined : t('canvas.directTooltip')}
      className={`relative w-[276px] rounded-2xl px-3.5 py-3 shadow-sm ${
        isBlock
          ? 'border border-rose-200 bg-rose-50/70 dark:border-rose-900/70 dark:bg-rose-950/30'
          : 'border-2 border-dashed border-sky-300 bg-sky-50/70 dark:border-sky-800/80 dark:bg-sky-950/25'
      }`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className={`!h-3.5 !w-3.5 !border-2 !border-white dark:!border-slate-900 ${
          isBlock ? '!bg-rose-600' : '!bg-sky-600'
        }`}
      />
      <div className="flex items-start gap-2.5">
        <div
          className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-xl ${
            isBlock
              ? 'bg-rose-100 text-rose-600 dark:bg-rose-900/60 dark:text-rose-300'
              : 'bg-sky-100 text-sky-700 dark:bg-sky-900/60 dark:text-sky-300'
          }`}
        >
          {isBlock ? <Ban className="h-4 w-4" /> : <Route className="h-4 w-4" />}
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-start justify-between gap-2">
            <span className="text-sm font-semibold leading-tight text-slate-900 dark:text-slate-100">
              {isBlock ? t('canvas.blockTitle') : t('canvas.directTitle')}
            </span>
            {data.connectedCount > 0 && (
              <span className="shrink-0 rounded-full bg-white/80 px-2 py-0.5 text-[11px] font-semibold text-slate-700 ring-1 ring-slate-200 dark:bg-slate-800 dark:text-slate-200 dark:ring-slate-700">
                {data.connectedCount}
              </span>
            )}
          </div>
          {(!isBlock || data.isDefault) && (
            <div className="mt-1 flex flex-wrap items-center gap-1">
              {!isBlock && (
                <span className="shrink-0 rounded-full bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 dark:bg-sky-950 dark:text-sky-300">
                  {t('canvas.directBadge')}
                </span>
              )}
              {data.isDefault && (
                <span
                  className={`shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                    isBlock
                      ? 'bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300'
                      : 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300'
                  }`}
                >
                  {t('canvas.defaultBadge')}
                </span>
              )}
            </div>
          )}
          <div className="mt-1 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
            {isBlock ? t('canvas.blockSubtitle') : t('canvas.directSubtitle')}
          </div>
        </div>
      </div>
    </div>
  );
}

function DnsNodeCard({ data }: NodeProps<DnsFlowNode>) {
  const { dns, uiDir, onEdit } = data;
  return (
    <div
      dir={uiDir}
      onClick={() => onEdit(dns)}
      className="relative w-[256px] cursor-pointer rounded-2xl border border-cyan-200 bg-white px-3.5 py-2.5 shadow-sm transition hover:border-cyan-400 hover:shadow-md dark:border-cyan-900/70 dark:bg-slate-900"
    >
      <Handle
        type="source"
        position={Position.Right}
        id="dns-route-out"
        className="!h-3 !w-3 !border-2 !border-white !bg-cyan-600 dark:!border-slate-900"
      />
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-cyan-50 text-cyan-600 dark:bg-cyan-950/60 dark:text-cyan-400">
          <Globe className="h-4 w-4" />
        </div>
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
              {dns.name}
            </span>
            <span className="shrink-0 rounded-full bg-cyan-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-700 dark:bg-cyan-950/60 dark:text-cyan-300">
              {dns.kind}
            </span>
          </div>
          <div dir="ltr" className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
            {dns.endpoint}
            {dns.port ? `:${dns.port}` : ''}
          </div>
        </div>
      </div>
    </div>
  );
}

function HotspotNodeCard({ data }: NodeProps<HotspotFlowNode>) {
  const { t } = useTranslation();
  const { status, ssid, sourceAdapterName, uiDir, onOpenHotspot } = data;
  const active = Boolean(status?.active);
  const unsupported = status !== null && !status.supported;

  return (
    <div
      dir={uiDir}
      onClick={onOpenHotspot}
      className={`relative w-[276px] cursor-pointer rounded-2xl border px-3.5 py-3 shadow-sm transition hover:shadow-md ${
        active
          ? 'border-emerald-300 bg-emerald-50/60 dark:border-emerald-800 dark:bg-emerald-950/25'
          : unsupported
            ? 'border-amber-200 bg-amber-50/40 dark:border-amber-900/60 dark:bg-slate-900/80'
            : 'border-violet-200 bg-white hover:border-violet-400 dark:border-violet-900/70 dark:bg-slate-900'
      }`}
    >
      <Handle
        type="target"
        position={Position.Left}
        id="hotspot-source-in"
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-violet-600 dark:!border-slate-900"
      />
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-xl ${
              active
                ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/60 dark:text-emerald-300'
                : 'bg-violet-50 text-violet-600 dark:bg-violet-950/70 dark:text-violet-300'
            }`}
          >
            <Radio className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
              {t('hotspot.nodeTitle')}
            </div>
            <div dir="ltr" className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
              {ssid}
            </div>
          </div>
        </div>
        <span
          className={`inline-flex shrink-0 items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
            active
              ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
              : unsupported
                ? 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'
                : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
          }`}
        >
          <span className={`h-1.5 w-1.5 rounded-full ${active ? 'bg-emerald-500' : 'bg-slate-400'}`} />
          {active
            ? t('hotspot.statusActive')
            : unsupported
              ? t('hotspot.statusUnsupported')
              : t('hotspot.statusStopped')}
        </span>
      </div>
      <div className="mt-2 flex items-center justify-between gap-2 border-t border-slate-100 pt-2 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
        <span className="truncate">
          {sourceAdapterName
            ? `${t('hotspot.viaPrefix')} ${sourceAdapterName}`
            : t('hotspot.sourceAdapterAuto')}
        </span>
        {active && (
          <span className="shrink-0 font-mono text-[10px] text-emerald-700 dark:text-emerald-300">
            {status?.client_count ?? 0} · {status?.subnet_cidr ?? '192.168.137.0/24'}
          </span>
        )}
      </div>
    </div>
  );
}

function HotspotClientsNodeCard({ data }: NodeProps<HotspotClientsFlowNode>) {
  const { t } = useTranslation();
  return (
    <div
      dir={data.uiDir}
      onClick={data.onOpenHotspot}
      className="relative w-[256px] cursor-pointer rounded-2xl border-2 border-dashed border-violet-300/90 bg-gradient-to-br from-violet-50/80 to-white px-3.5 py-2.5 shadow-sm transition hover:border-violet-400 hover:shadow-md dark:border-violet-800/80 dark:from-violet-950/35 dark:to-slate-900"
    >
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-violet-100 text-violet-700 dark:bg-violet-950 dark:text-violet-300">
          <Radio className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
              {t('hotspot.clientsNodeTitle')}
            </span>
            {data.active && (
              <span className="rounded-full bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300">
                {data.clientCount}
              </span>
            )}
          </div>
          <div className="truncate text-[10px] text-slate-500 dark:text-slate-400">
            {t('hotspot.clientsNodeSubtitle')}
          </div>
        </div>
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-violet-600 dark:!border-slate-900"
      />
    </div>
  );
}

const NODE_TYPES: NodeTypes = {
  appNode: AppNodeCard,
  defaultRuleNode: DefaultRuleNodeCard,
  proxyNode: ProxyNodeCard,
  adapterNode: AdapterNodeCard,
  specialNode: SpecialNodeCard,
  dnsNode: DnsNodeCard,
  hotspotNode: HotspotNodeCard,
  hotspotClientsNode: HotspotClientsNodeCard,
};

interface CanvasInnerProps {
  onOpenAddApps: () => void;
  onOpenAddProxy: () => void;
  onEditProxy: (proxy: Proxy) => void;
  onDeleteProxy: (proxy: Proxy) => void;
  onOpenChildren: (appId: string) => void;
  onOpenAddDns: () => void;
  onEditDns: (dns: import('../types').DnsServer) => void;
  onOpenHotspot: () => void;
}

function CanvasInner({
  onOpenAddApps,
  onOpenAddProxy,
  onEditProxy,
  onDeleteProxy,
  onOpenChildren,
  onOpenAddDns,
  onEditDns,
  onOpenHotspot,
}: CanvasInnerProps) {
  const { t, i18n } = useTranslation();
  const uiDir: 'rtl' | 'ltr' = i18n.language === 'fa' ? 'rtl' : 'ltr';
  const { fitView, getNode, setCenter, getZoom } = useReactFlow();

  const config = useAppStore((s) => s.config);
  const status = useAppStore((s) => s.status);
  const iconCache = useAppStore((s) => s.iconCache);
  const childTreeByApp = useAppStore((s) => s.childTreeByApp);
  const networkAdapters = useAppStore((s) => s.networkAdapters);
  const hotspotStatus = useAppStore((s) => s.hotspotStatus);
  const setHotspotSourceAdapter = useAppStore((s) => s.setHotspotSourceAdapter);
  const setHotspotProxyTarget = useAppStore((s) => s.setHotspotProxyTarget);
  const loadingAdapters = useAppStore((s) => s.loadingAdapters);
  const proxyHealth = useAppStore((s) => s.proxyHealth);
  const testingProxyIds = useAppStore((s) => s.testingProxyIds);
  const testingAllProxies = useAppStore((s) => s.testingAllProxies);
  const loopGuardExes = useAppStore((s) => s.loopGuardExes);
  const activeAppTimestamps = useAppStore((s) => s.activeAppTimestamps);
  const defaultActiveTimestamp = useAppStore((s) => s.defaultActiveTimestamp);
  const highlightedAppId = useAppStore((s) => s.highlightedAppId);
  const highlightApp = useAppStore((s) => s.highlightApp);
  const setAppTarget = useAppStore((s) => s.setAppTarget);
  const setDefaultTarget = useAppStore((s) => s.setDefaultTarget);
  const setProxyAdapter = useAppStore((s) => s.setProxyAdapter);
  const setProxyUpstream = useAppStore((s) => s.setProxyUpstream);
  const refreshNetworkAdapters = useAppStore((s) => s.refreshNetworkAdapters);
  const setAppChildren = useAppStore((s) => s.setAppChildren);
  const setAppPositions = useAppStore((s) => s.setAppPositions);
  const removeApp = useAppStore((s) => s.removeApp);
  const testProxy = useAppStore((s) => s.testProxy);
  const testAllProxies = useAppStore((s) => s.testAllProxies);

  const [search, setSearch] = useState('');
  const [showOfflineAdapters, setShowOfflineAdapters] = useState(false);
  const [dismissedOnboarding, setDismissedOnboarding] = useState(false);
  const [nodes, setNodes, onNodesChange] = useNodesState<RouteNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const fittedOnce = useRef(false);
  const canvasContainerRef = useRef<HTMLDivElement | null>(null);
  const [containerReady, setContainerReady] = useState(false);
  const nodesInitialized = useNodesInitialized();

  useEffect(() => {
    const el = canvasContainerRef.current;
    if (!el) return;

    const updateSize = () => {
      const rect = el.getBoundingClientRect();
      setContainerReady(rect.width > 0 && rect.height > 0);
    };
    updateSize();

    const observer = new ResizeObserver(() => {
      updateSize();
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const filteredApps = useMemo(() => {
    const apps = config?.apps ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return apps;
    return apps.filter(
      (a) =>
        a.display_name.toLowerCase().includes(q) || a.exe_path.toLowerCase().includes(q),
    );
  }, [config?.apps, search]);

  const handleToggleChildren = useCallback(
    (appId: string, next: boolean) => {
      void setAppChildren(appId, next);
    },
    [setAppChildren],
  );

  const handleRemoveApp = useCallback(
    (appId: string) => {
      void removeApp(appId);
    },
    [removeApp],
  );

  const handleTestProxy = useCallback(
    (id: string) => {
      void testProxy(id);
    },
    [testProxy],
  );

  useEffect(() => {
    if (!config) return;

    const adapterById = new Map(networkAdapters.map((a) => [a.id, a]));
    const counts: Record<string, number> = {};
    const referencedAdapterIds = new Set<string>();
    for (const app of config.apps) {
      const tid = targetToNodeId(app.target);
      counts[tid] = (counts[tid] ?? 0) + 1;
      if (app.target.type === 'adapter') {
        referencedAdapterIds.add(app.target.adapter_id);
      }
    }
    for (const proxy of config.proxies) {
      if (proxy.adapter_id) {
        const aid = adapterNodeId(proxy.adapter_id);
        counts[aid] = (counts[aid] ?? 0) + 1;
        referencedAdapterIds.add(proxy.adapter_id);
      }
    }

    const defaultTarget = config.settings.default_target;
    if (defaultTarget.type === 'adapter') {
      referencedAdapterIds.add(defaultTarget.adapter_id);
    }
    const defaultTargetNodeId = targetToNodeId(defaultTarget);
    const minAppY = config.apps.reduce((min, app) => {
      const y = app.canvas && Number.isFinite(app.canvas[1]) ? app.canvas[1] : 176;
      return Math.min(min, y);
    }, Infinity);
    const defaultY = Number.isFinite(minAppY) ? Math.min(40, minAppY - 128) : 40;

    const nextNodes: RouteNode[] = [
      {
        id: DEFAULT_RULE_NODE_ID,
        type: 'defaultRuleNode',
        position: { x: 40, y: defaultY },
        draggable: false,
        data: {
          uiDir,
        },
      },
    ];

    filteredApps.forEach((app, idx) => {
      const pos =
        app.canvas && Number.isFinite(app.canvas[0]) && Number.isFinite(app.canvas[1])
          ? { x: app.canvas[0], y: app.canvas[1] }
          : { x: 40, y: 176 + idx * 116 };
      const key = getNormalizedExeKey(app.exe_path);
      const childNodes = childTreeByApp[app.id] ?? [];
      nextNodes.push({
        id: appNodeId(app.id),
        type: 'appNode',
        position: pos,
        data: {
          app,
          icon: iconCache[key],
          loopGuarded: Boolean(loopGuardExes[key]),
          highlighted: highlightedAppId === app.id,
          overrideCount: (app.child_rules ?? []).length,
          liveChildCount: childNodes.filter((c) => c.is_running).length,
          observedChildCount: childNodes.length,
          uiDir,
          onToggleChildren: handleToggleChildren,
          onOpenChildren,
          onRemove: handleRemoveApp,
        },
      });
    });

    // Compute proxy chain depth so chained hops spread cleanly left-to-right:
    // entry proxies (depth > 0) sit closer to Apps, root/exit proxies (depth = 0) sit next to Adapters.
    const proxyById = new Map(config.proxies.map((p) => [p.id, p]));
    const depthMemo = new Map<string, number>();
    const getDepth = (id: string, visiting = new Set<string>()): number => {
      const cached = depthMemo.get(id);
      if (cached !== undefined) return cached;
      if (visiting.has(id)) return 0;
      visiting.add(id);
      const up = proxyById.get(id)?.upstream_proxy_id;
      const d = up && proxyById.has(up) ? 1 + getDepth(up, visiting) : 0;
      depthMemo.set(id, d);
      return d;
    };
    let maxDepth = 0;
    for (const p of config.proxies) {
      maxDepth = Math.max(maxDepth, getDepth(p.id));
    }

    const rightX = 520;
    const chainColGap = 340;
    let rightY = 40;
    for (const proxy of config.proxies) {
      const pid = proxyNodeId(proxy.id);
      const boundAdapter = proxy.adapter_id ? adapterById.get(proxy.adapter_id) : undefined;
      const upstreamProxy = proxy.upstream_proxy_id
        ? proxyById.get(proxy.upstream_proxy_id)
        : undefined;
      const depth = getDepth(proxy.id);
      const colX = rightX + (maxDepth - depth) * chainColGap;
      nextNodes.push({
        id: pid,
        type: 'proxyNode',
        position: { x: colX, y: rightY },
        draggable: false,
        data: {
          proxy,
          health: proxyHealth[proxy.id],
          testing: Boolean(testingProxyIds[proxy.id]),
          connectedCount: counts[pid] ?? 0,
          isDefault: defaultTargetNodeId === pid,
          adapterName: proxy.adapter_id ? (boundAdapter?.name ?? proxy.adapter_id) : null,
          adapterOnline: Boolean(boundAdapter?.is_up),
          upstreamProxyName: upstreamProxy?.name ?? null,
          uiDir,
          onTest: handleTestProxy,
          onEdit: onEditProxy,
          onDelete: onDeleteProxy,
        },
      });
      rightY += 134;
    }

    if (config.proxies.length > 0) {
      rightY += 28;
    }

    nextNodes.push({
      id: TARGET_DIRECT_NODE_ID,
      type: 'specialNode',
      position: { x: rightX, y: rightY },
      draggable: false,
      data: {
        kind: 'direct',
        connectedCount: counts[TARGET_DIRECT_NODE_ID] ?? 0,
        isDefault: defaultTargetNodeId === TARGET_DIRECT_NODE_ID,
        uiDir,
      },
    });
    rightY += 102;

    nextNodes.push({
      id: TARGET_BLOCK_NODE_ID,
      type: 'specialNode',
      position: { x: rightX, y: rightY },
      draggable: false,
      data: {
        kind: 'block',
        connectedCount: counts[TARGET_BLOCK_NODE_ID] ?? 0,
        isDefault: defaultTargetNodeId === TARGET_BLOCK_NODE_ID,
        uiDir,
      },
    });

    // Column 3: System network adapters (online + referenced offline + synthetic placeholders)
    const adapterX = maxDepth > 0 ? rightX + (maxDepth + 1) * chainColGap + 80 : 960;
    let adapterY = 40;
    const sortedAdapters = [...networkAdapters].sort((a, b) => {
      if (a.is_up !== b.is_up) return a.is_up ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    const visibleAdapters: Array<{ adapter: NetworkAdapterInfo; isMissing: boolean }> = sortedAdapters
      .filter((a) => showOfflineAdapters || a.is_up || referencedAdapterIds.has(a.id))
      .map((adapter) => ({ adapter, isMissing: false }));

    for (const refId of referencedAdapterIds) {
      if (!adapterById.has(refId)) {
        visibleAdapters.push({
          adapter: {
            id: refId,
            name: refId,
            description: t('adapters.missingTitle'),
            kind: 'other',
            is_up: false,
            if_index_v4: null,
            if_index_v6: null,
            ipv4_addrs: [],
            ipv6_addrs: [],
            gateways: [],
            mac_address: null,
            link_speed_mbps: null,
          },
          isMissing: true,
        });
      }
    }

    for (const { adapter, isMissing } of visibleAdapters) {
      const aid = adapterNodeId(adapter.id);
      nextNodes.push({
        id: aid,
        type: 'adapterNode',
        position: { x: adapterX, y: adapterY },
        draggable: false,
        data: {
          adapter,
          connectedCount: counts[aid] ?? 0,
          isDefault: defaultTargetNodeId === aid,
          isMissing,
          uiDir,
        },
      });
      adapterY += 124;
    }

    // Mobile Hotspot AP node sits cleanly at the bottom of Column 3 (or right of adapters).
    const hotspotSourceId = config.hotspot?.source_adapter_id ?? hotspotStatus?.source_adapter_id ?? null;
    const hotspotSourceAdapter = hotspotSourceId ? adapterById.get(hotspotSourceId) : undefined;
    nextNodes.push({
      id: HOTSPOT_NODE_ID,
      type: 'hotspotNode',
      position: { x: adapterX + 340, y: 40 },
      draggable: false,
      data: {
        status: hotspotStatus,
        ssid: config.hotspot?.ssid ?? hotspotStatus?.ssid ?? 'Easy-Proxy-AP',
        sourceAdapterName: hotspotSourceAdapter?.name ?? hotspotSourceId,
        uiDir,
        onOpenHotspot,
      },
    });

    // DNS servers sit cleanly below the app list in Column 1, wired via dotted cyan edges to route_via.
    const dnsList = config.dns_servers ?? [];
    let dnsY = 176 + filteredApps.length * 116 + (dnsList.length > 0 ? 40 : 0);
    for (const dns of dnsList) {
      nextNodes.push({
        id: `dns:${dns.id}`,
        type: 'dnsNode',
        position: { x: 40, y: dnsY },
        draggable: false,
        data: {
          dns,
          uiDir,
          onEdit: onEditDns,
        },
      });
      dnsY += 96;
    }

    // Hotspot Clients source node sits below DNS servers in Column 1 so users can wire
    // Hotspot Clients -> Proxy A -> Proxy B -> Adapter (Phase 3).
    const hotspotProxyTarget = config.hotspot?.proxy_target ?? { type: 'direct' as const };
    nextNodes.push({
      id: HOTSPOT_CLIENTS_NODE_ID,
      type: 'hotspotClientsNode',
      position: { x: 40, y: dnsY + (dnsList.length > 0 ? 12 : 28) },
      draggable: false,
      data: {
        active: Boolean(hotspotStatus?.active),
        clientCount: hotspotStatus?.client_count ?? 0,
        uiDir,
        onOpenHotspot,
      },
    });

    const running = status.state === 'running';
    const now = Date.now();
    const proxySet = new Set(config.proxies.map((p) => p.id));

    const nextEdges: Edge[] = [];
    if (defaultTarget.type !== 'proxy' || proxySet.has(defaultTarget.proxy_id)) {
      nextEdges.push(
        buildRouteEdge({
          id: `edge:default:${defaultTargetNodeId}`,
          source: DEFAULT_RULE_NODE_ID,
          target: defaultTarget,
          running,
          recentlyActive: now - defaultActiveTimestamp < 5000,
        }),
      );
    }

    for (const app of filteredApps) {
      if (app.target.type === 'proxy' && !proxySet.has(app.target.proxy_id)) continue;

      const targetId = targetToNodeId(app.target);
      nextEdges.push(
        buildRouteEdge({
          id: `edge:${app.id}:${targetId}`,
          source: appNodeId(app.id),
          target: app.target,
          running,
          recentlyActive: now - (activeAppTimestamps[app.id] ?? 0) < 5000,
        }),
      );
    }

    for (const proxy of config.proxies) {
      if (proxy.upstream_proxy_id && proxySet.has(proxy.upstream_proxy_id)) {
        nextEdges.push(
          buildProxyChainEdge({
            proxyId: proxy.id,
            upstreamProxyId: proxy.upstream_proxy_id,
            running,
          }),
        );
      } else if (proxy.adapter_id) {
        nextEdges.push(
          buildProxyAdapterEdge({
            proxyId: proxy.id,
            adapterId: proxy.adapter_id,
            running,
          }),
        );
      }
    }

    for (const dns of dnsList) {
      if (dns.route_via.type === 'proxy' && !proxySet.has(dns.route_via.proxy_id)) continue;
      nextEdges.push({
        id: `edge:dns-route:${dns.id}`,
        source: `dns:${dns.id}`,
        sourceHandle: 'dns-route-out',
        target: targetToNodeId(dns.route_via),
        type: 'default',
        deletable: false,
        animated: running && dns.route_via.type !== 'direct',
        style: {
          stroke: '#0891b2',
          strokeWidth: 1.75,
          strokeDasharray: '4 4',
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: '#0891b2',
          width: 14,
          height: 14,
        },
      });
    }

    if (hotspotProxyTarget.type !== 'proxy' || proxySet.has(hotspotProxyTarget.proxy_id)) {
      nextEdges.push(
        buildRouteEdge({
          id: `edge:hotspot-clients:${targetToNodeId(hotspotProxyTarget)}`,
          source: HOTSPOT_CLIENTS_NODE_ID,
          target: hotspotProxyTarget,
          running: running && Boolean(hotspotStatus?.active),
          recentlyActive: false,
        }),
      );
    }

    if (config.hotspot?.source_adapter_id) {
      nextEdges.push({
        id: `edge:adapter-hotspot:${config.hotspot.source_adapter_id}`,
        source: adapterNodeId(config.hotspot.source_adapter_id),
        sourceHandle: 'adapter-share-out',
        target: HOTSPOT_NODE_ID,
        targetHandle: 'hotspot-source-in',
        type: 'default',
        deletable: true,
        animated: Boolean(hotspotStatus?.active),
        style: {
          stroke: '#7c3aed',
          strokeWidth: 2.25,
          strokeDasharray: '6 4',
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: '#7c3aed',
          width: 16,
          height: 16,
        },
      });
    }

    setNodes((prev) => {
      const prevById = new Map(prev.map((n) => [n.id, n]));
      return nextNodes.map((next) => {
        const existing = prevById.get(next.id);
        if (!existing) return next;
        return {
          ...next,
          ...(existing.measured ? { measured: existing.measured } : {}),
          ...(existing.selected !== undefined ? { selected: existing.selected } : {}),
          ...(existing.dragging !== undefined ? { dragging: existing.dragging } : {}),
          position: existing.dragging ? existing.position : next.position,
        };
      });
    });
    setEdges(nextEdges);
  }, [
    config,
    filteredApps,
    iconCache,
    childTreeByApp,
    networkAdapters,
    hotspotStatus,
    showOfflineAdapters,
    proxyHealth,
    testingProxyIds,
    loopGuardExes,
    activeAppTimestamps,
    defaultActiveTimestamp,
    highlightedAppId,
    status.state,
    uiDir,
    t,
    handleToggleChildren,
    onOpenChildren,
    handleRemoveApp,
    handleTestProxy,
    onEditProxy,
    onDeleteProxy,
    onEditDns,
    onOpenHotspot,
    setNodes,
    setEdges,
  ]);

  useEffect(() => {
    if (fittedOnce.current || !nodesInitialized || !containerReady || nodes.length === 0) {
      return;
    }
    const frameId = window.requestAnimationFrame(() => {
      fittedOnce.current = true;
      void fitView({ padding: 0.22, maxZoom: 1.05, duration: 200 });
    });
    return () => window.cancelAnimationFrame(frameId);
  }, [nodesInitialized, containerReady, nodes.length, fitView]);

  // Pan and center canvas on the highlighted app node when clicked in ConnectionsDrawer.
  useEffect(() => {
    if (!highlightedAppId || !config || !containerReady) return;
    const appIdx = config.apps.findIndex((a) => a.id === highlightedAppId);
    if (appIdx < 0) return;

    const isVisible = filteredApps.some((a) => a.id === highlightedAppId);
    if (!isVisible) {
      setSearch('');
    }

    const app = config.apps[appIdx];
    const nodeId = appNodeId(highlightedAppId);
    const frameId = window.requestAnimationFrame(() => {
      const flowNode = getNode(nodeId);
      const rawX = flowNode ? flowNode.position.x : app.canvas ? app.canvas[0] : 40;
      const rawY = flowNode ? flowNode.position.y : app.canvas ? app.canvas[1] : 176 + appIdx * 116;
      const x = Number.isFinite(rawX) ? rawX : 40;
      const y = Number.isFinite(rawY) ? rawY : 176 + appIdx * 116;
      const width = flowNode?.measured?.width ?? 256;
      const height = flowNode?.measured?.height ?? 96;
      const currentZoom = getZoom();
      const targetZoom = Number.isFinite(currentZoom)
        ? Math.min(Math.max(currentZoom, 0.85), 1.15)
        : 1;
      void setCenter(x + width / 2, y + height / 2, { zoom: targetZoom, duration: 350 });
    });

    return () => window.cancelAnimationFrame(frameId);
  }, [highlightedAppId, config, filteredApps, containerReady, getNode, getZoom, setCenter]);

  const isValidConnection = useCallback(
    (conn: Edge | Connection) => {
      if (!conn.source || !conn.target) return false;
      if (conn.source.startsWith('target:adapter:') && conn.target === HOTSPOT_NODE_ID) {
        return true;
      }
      if (conn.source.startsWith('target:proxy:')) {
        if (conn.target.startsWith('target:adapter:')) return true;
        if (conn.target.startsWith('target:proxy:')) {
          const srcId = conn.source.slice('target:proxy:'.length);
          const dstId = conn.target.slice('target:proxy:'.length);
          if (srcId === dstId) return false;
          // Reject cycles (walking dstId's upstream chain must not hit srcId).
          const byId = new Map((config?.proxies ?? []).map((p) => [p.id, p]));
          let cur: string | null | undefined = dstId;
          const seen = new Set<string>();
          while (cur) {
            if (cur === srcId || seen.has(cur)) return false;
            seen.add(cur);
            cur = byId.get(cur)?.upstream_proxy_id;
          }
          return true;
        }
        return false;
      }
      if (
        conn.source === DEFAULT_RULE_NODE_ID ||
        conn.source === HOTSPOT_CLIENTS_NODE_ID ||
        conn.source.startsWith('app:')
      ) {
        return nodeIdToTarget(conn.target) !== null;
      }
      return false;
    },
    [config?.proxies],
  );

  const handleConnect = useCallback(
    (conn: Connection) => {
      if (!conn.source || !conn.target) return;
      if (conn.source.startsWith('target:adapter:') && conn.target === HOTSPOT_NODE_ID) {
        const adapterId = conn.source.slice('target:adapter:'.length);
        void setHotspotSourceAdapter(adapterId);
        return;
      }
      if (conn.source.startsWith('target:proxy:') && conn.target.startsWith('target:adapter:')) {
        const proxyId = conn.source.slice('target:proxy:'.length);
        const adapterId = conn.target.slice('target:adapter:'.length);
        void setProxyAdapter(proxyId, adapterId);
        return;
      }
      if (conn.source.startsWith('target:proxy:') && conn.target.startsWith('target:proxy:')) {
        const proxyId = conn.source.slice('target:proxy:'.length);
        const upstreamProxyId = conn.target.slice('target:proxy:'.length);
        void setProxyUpstream(proxyId, upstreamProxyId);
        return;
      }
      const target = nodeIdToTarget(conn.target);
      if (!target) return;
      if (conn.source === DEFAULT_RULE_NODE_ID) {
        void setDefaultTarget(target);
        return;
      }
      if (conn.source === HOTSPOT_CLIENTS_NODE_ID) {
        void setHotspotProxyTarget(target);
        return;
      }
      if (!conn.source.startsWith('app:')) return;
      const appId = conn.source.slice('app:'.length);
      // Connecting replaces the previous outgoing edge automatically.
      void setAppTarget(appId, target);
    },
    [
      setAppTarget,
      setDefaultTarget,
      setHotspotProxyTarget,
      setHotspotSourceAdapter,
      setProxyAdapter,
      setProxyUpstream,
    ],
  );

  const handleEdgesDelete = useCallback(
    (deleted: Edge[]) => {
      for (const edge of deleted) {
        if (edge.source.startsWith('target:adapter:') && edge.target === HOTSPOT_NODE_ID) {
          void setHotspotSourceAdapter(null);
          continue;
        }
        if (edge.source.startsWith('target:proxy:') && edge.target.startsWith('target:adapter:')) {
          const proxyId = edge.source.slice('target:proxy:'.length);
          void setProxyAdapter(proxyId, null);
          continue;
        }
        if (edge.source.startsWith('target:proxy:') && edge.target.startsWith('target:proxy:')) {
          const proxyId = edge.source.slice('target:proxy:'.length);
          void setProxyUpstream(proxyId, null);
          continue;
        }
        if (edge.target === TARGET_DIRECT_NODE_ID) continue;
        if (edge.source === DEFAULT_RULE_NODE_ID) {
          void setDefaultTarget({ type: 'direct' });
          continue;
        }
        if (edge.source === HOTSPOT_CLIENTS_NODE_ID) {
          void setHotspotProxyTarget({ type: 'direct' });
          continue;
        }
        if (edge.source.startsWith('app:')) {
          const appId = edge.source.slice('app:'.length);
          void setAppTarget(appId, { type: 'direct' });
        }
      }
    },
    [
      setAppTarget,
      setDefaultTarget,
      setHotspotProxyTarget,
      setHotspotSourceAdapter,
      setProxyAdapter,
      setProxyUpstream,
    ],
  );

  const handleNodeDragStop = useCallback<OnNodeDrag<RouteNode>>(
    (_event, node) => {
      if (node.type !== 'appNode') return;
      const appId = node.id.slice('app:'.length);
      void setAppPositions([{ app_id: appId, x: Math.round(node.position.x), y: Math.round(node.position.y) }]);
    },
    [setAppPositions],
  );

  const handleAutoLayout = useCallback(() => {
    if (!config) return;
    // Group apps by target order (each proxy in order, then adapters, Direct, Block) to minimize edge crossings.
    const targetRank = (target: Target): number => {
      if (target.type === 'proxy') {
        const idx = config.proxies.findIndex((p) => p.id === target.proxy_id);
        return idx >= 0 ? idx : 900;
      }
      if (target.type === 'adapter') return 950;
      if (target.type === 'direct') return 1000;
      return 1100;
    };
    const sorted = [...config.apps].sort((a, b) => {
      const diff = targetRank(a.target) - targetRank(b.target);
      return diff !== 0 ? diff : a.display_name.localeCompare(b.display_name);
    });
    const updates = sorted.map((app, idx) => ({
      app_id: app.id,
      x: 40,
      y: 176 + idx * 116,
    }));
    void setAppPositions(updates).then(() => {
      window.setTimeout(() => {
        void fitView({ padding: 0.2, maxZoom: 1.05, duration: 300 });
      }, 40);
    });
  }, [config, setAppPositions, fitView]);

  const isEmpty =
    (config?.apps.length ?? 0) === 0 &&
    (config?.proxies.length ?? 0) === 0 &&
    (config?.settings.default_target.type ?? 'direct') === 'direct';

  useEffect(() => {
    if (!isEmpty || dismissedOnboarding) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDismissedOnboarding(true);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isEmpty, dismissedOnboarding]);

  return (
    <div className="relative flex min-h-0 flex-1 flex-col overflow-hidden bg-slate-50 dark:bg-slate-950">
      {/* Sub-toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 bg-white/80 px-4 py-2 backdrop-blur dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onOpenAddApps}
            className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t('actions.addApps')}</span>
          </button>

          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400 ltr:left-2.5 rtl:right-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('canvas.searchApps')}
              className="w-44 rounded-xl border border-slate-200 bg-white py-1.5 text-xs text-slate-900 placeholder-slate-400 outline-none transition focus:border-blue-500 ltr:pl-8 ltr:pr-2.5 rtl:pl-2.5 rtl:pr-8 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>
        </div>

        <div className="hidden text-[11px] text-slate-500 lg:block dark:text-slate-400">
          {t('canvas.deleteEdgeHint')}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowOfflineAdapters((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-xl border px-2.5 py-1.5 text-xs font-medium transition ${
              showOfflineAdapters
                ? 'border-teal-300 bg-teal-50 text-teal-800 dark:border-teal-800 dark:bg-teal-950/60 dark:text-teal-300'
                : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800'
            }`}
          >
            <Network className="h-3.5 w-3.5" />
            <span>{t('adapters.showOffline')}</span>
          </button>
          <button
            type="button"
            disabled={loadingAdapters}
            onClick={() => void refreshNetworkAdapters()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingAdapters ? 'animate-spin' : ''}`} />
            <span>{t('adapters.refresh')}</span>
          </button>
          <button
            type="button"
            disabled={testingAllProxies || (config?.proxies.length ?? 0) === 0}
            onClick={() => void testAllProxies()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {testingAllProxies ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-600 dark:text-blue-400" />
            ) : (
              <Zap className="h-3.5 w-3.5" />
            )}
            <span>{testingAllProxies ? t('actions.testingAll') : t('actions.testAll')}</span>
          </button>
          <button
            type="button"
            onClick={handleAutoLayout}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <LayoutGrid className="h-3.5 w-3.5" />
            <span>{t('actions.autoLayout')}</span>
          </button>
          <button
            type="button"
            onClick={onOpenAddDns}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-cyan-700"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t('actions.addDns')}</span>
          </button>
          <button
            type="button"
            onClick={onOpenAddProxy}
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t('actions.addProxy')}</span>
          </button>
        </div>
      </div>

      {/* React Flow canvas is ALWAYS dir="ltr" so flow runs Left (Apps) -> Right (Proxies) */}
      <div
        ref={canvasContainerRef}
        dir="ltr"
        className="relative min-h-0 h-full w-full flex-1 overflow-hidden"
      >
        <ReactFlow
          className="h-full w-full"
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onConnect={handleConnect}
          isValidConnection={isValidConnection}
          onEdgesDelete={handleEdgesDelete}
          onNodeDragStop={handleNodeDragStop}
          onPaneClick={() => {
            if (highlightedAppId) highlightApp(null);
          }}
          onNodeClick={() => {
            if (highlightedAppId) highlightApp(null);
          }}
          deleteKeyCode={['Backspace', 'Delete']}
          minZoom={0.45}
          maxZoom={1.5}
          proOptions={{ hideAttribution: true }}
        >
          <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color="#94a3b8" className="opacity-35" />
          <Controls showInteractive={false} className="!rounded-xl !border-slate-200 !shadow-sm dark:!border-slate-700" />
        </ReactFlow>

        {/* First-run 3-step onboarding card (dismissible so Column 3 adapters remain accessible) */}
        {isEmpty && !dismissedOnboarding && (
          <div
            dir={uiDir}
            className="pointer-events-none absolute inset-0 flex items-center justify-center p-6"
          >
            <div className="pointer-events-auto relative max-w-md rounded-2xl border border-slate-200/90 bg-white/95 p-6 shadow-xl backdrop-blur dark:border-slate-800 dark:bg-slate-900/95">
              <button
                type="button"
                onClick={() => setDismissedOnboarding(true)}
                aria-label={t('actions.dismiss')}
                title={t('actions.dismiss')}
                className="absolute top-3.5 rounded-lg p-1 text-slate-400 transition hover:bg-slate-100 hover:text-slate-600 ltr:right-3.5 rtl:left-3.5 dark:hover:bg-slate-800 dark:hover:text-slate-200"
              >
                <X className="h-4 w-4" />
              </button>
              <div className="text-base font-bold text-slate-900 dark:text-slate-100">
                {t('canvas.emptyTitle')}
              </div>
              <ol className="mt-3 space-y-2 text-xs text-slate-600 dark:text-slate-300">
                <li className="flex items-center gap-2">
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-blue-600 rtl:rotate-180" />
                  <span>{t('canvas.emptyStep1')}</span>
                </li>
                <li className="flex items-center gap-2">
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-indigo-600 rtl:rotate-180" />
                  <span>{t('canvas.emptyStep2')}</span>
                </li>
                <li className="flex items-center gap-2">
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-emerald-600 rtl:rotate-180" />
                  <span>{t('canvas.emptyStep3')}</span>
                </li>
              </ol>
              <div className="mt-5 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={onOpenAddApps}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-blue-700"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t('actions.addApps')}</span>
                </button>
                <button
                  type="button"
                  onClick={onOpenAddProxy}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t('actions.addProxy')}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export function CanvasView(props: CanvasInnerProps) {
  return (
    <ReactFlowProvider>
      <CanvasInner {...props} />
    </ReactFlowProvider>
  );
}
