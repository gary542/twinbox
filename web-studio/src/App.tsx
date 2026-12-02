import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertCircle,
  Cloud,
  Database,
  FileCode2,
  Flame,
  GitCompare,
  RefreshCw,
  Shield,
  X,
} from 'lucide-react';
import { api, normalizeTrace, subscribeEvents } from './api/client';
import type {
  ActiveTab,
  ApprovalItem,
  ChaosConfig,
  CloudStatusResponse,
  HealthResponse,
  PoliciesResponse,
  RunEntry,
  SandboxInfo,
  SandboxStateResponse,
  SnapshotInfo,
  ToastMessage,
  TraceEntry,
  TwinsResponse,
} from './types';
import { Header } from './components/Header';
import { ShareModal } from './components/ShareModal';
import { TraceTimelineView } from './views/TraceTimelineView';
import { StateDiffView } from './views/StateDiffView';
import { ChaosWorkbenchView } from './views/ChaosWorkbenchView';
import { PolicyGuardView } from './views/PolicyGuardView';
import { ArenaView } from './views/ArenaView';
import { SpecCompilerView } from './views/SpecCompilerView';
import { TwinsCloudView } from './views/TwinsCloudView';

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('traces');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [offline, setOffline] = useState(false);
  const [sseStatus, setSseStatus] = useState<'connecting' | 'connected' | 'disconnected'>(
    'connecting',
  );

  const [sandboxes, setSandboxes] = useState<SandboxInfo[]>([{ id: 'default', name: 'default' }]);
  const [activeSandbox, setActiveSandbox] = useState('default');
  const [snapshots, setSnapshots] = useState<SnapshotInfo[]>([]);

  const [traces, setTraces] = useState<TraceEntry[]>([]);
  const [stateData, setStateData] = useState<SandboxStateResponse | null>(null);
  const [twins, setTwins] = useState<TwinsResponse>({
    builtin: [],
    compiled: [],
    enterpriseCatalog: [],
  });
  const [chaos, setChaos] = useState<ChaosConfig>({ seed: 42, rules: [] });
  const [policies, setPolicies] = useState<PoliciesResponse>({ yaml: '', rules: [] });
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [runs, setRuns] = useState<RunEntry[]>([]);
  const [cloudStatus, setCloudStatus] = useState<CloudStatusResponse | null>(null);

  const [loading, setLoading] = useState(false);
  const [shareOpen, setShareOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const notify = useCallback(
    (kind: ToastMessage['kind'], title: string, detail?: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, kind, title, detail }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    [],
  );

  const fetchState = useCallback(async (sandboxId: string) => {
    try {
      const st = await api.getSandboxState(sandboxId);
      setStateData(st);
    } catch {
      // handled gracefully by offline state
    }
  }, []);

  const fetchSandboxes = useCallback(async () => {
    try {
      const sb = await api.getSandboxes();
      setSandboxes(sb.sandboxes);
      setSnapshots(sb.snapshots);
      setActiveSandbox((prev) => (sb.sandboxes.some((s) => s.id === prev) ? prev : sb.active));
    } catch {
      // ignore
    }
  }, []);

  const fetchTraces = useCallback(async () => {
    try {
      const list = await api.getTraces();
      setTraces(list);
    } catch {
      // ignore
    }
  }, []);

  const fetchApprovals = useCallback(async () => {
    try {
      const list = await api.getApprovals();
      setApprovals(list);
    } catch {
      // ignore
    }
  }, []);

  const fetchTwins = useCallback(async () => {
    try {
      const res = await api.getTwins();
      setTwins(res);
    } catch {
      // ignore
    }
  }, []);

  const hydrateAll = useCallback(
    async (targetSandbox?: string) => {
      setLoading(true);
      try {
        const healthRes = await api.getHealth();
        setHealth(healthRes);
        setOffline(false);

        const sbId = targetSandbox ?? healthRes.sandboxId ?? activeSandbox;

        const results = await Promise.allSettled([
          api.getSandboxes(),
          api.getSandboxState(sbId),
          api.getTraces(),
          api.getTwins(),
          api.getChaos(),
          api.getPolicies(),
          api.getApprovals(),
          api.getRuns(),
          api.getCloudStatus(),
        ]);

        if (results[0].status === 'fulfilled') {
          setSandboxes(results[0].value.sandboxes);
          setSnapshots(results[0].value.snapshots);
          if (!targetSandbox && results[0].value.active) {
            setActiveSandbox(results[0].value.active);
          }
        }
        if (results[1].status === 'fulfilled') setStateData(results[1].value);
        if (results[2].status === 'fulfilled') setTraces(results[2].value);
        if (results[3].status === 'fulfilled') setTwins(results[3].value);
        if (results[4].status === 'fulfilled') setChaos(results[4].value);
        if (results[5].status === 'fulfilled') setPolicies(results[5].value);
        if (results[6].status === 'fulfilled') setApprovals(results[6].value);
        if (results[7].status === 'fulfilled') setRuns(results[7].value);
        if (results[8].status === 'fulfilled') setCloudStatus(results[8].value);
      } catch {
        setOffline(true);
      } finally {
        setLoading(false);
      }
    },
    [activeSandbox],
  );

  useEffect(() => {
    void hydrateAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // SSE Live Event Stream
  useEffect(() => {
    const unsubscribe = subscribeEvents(
      (evt) => {
        if (evt.type === 'trace' && evt.payload && typeof evt.payload === 'object') {
          const entry = normalizeTrace(evt.payload as Record<string, unknown>, Date.now());
          setTraces((prev) => {
            const exists = prev.some((t) => t.seq === entry.seq && entry.seq > 0);
            if (exists) {
              return prev.map((t) => (t.seq === entry.seq ? entry : t));
            }
            return [...prev, entry].slice(-500);
          });
          void fetchState(activeSandbox);
        } else if (evt.type === 'snapshot' || evt.type === 'reset') {
          void fetchSandboxes();
          void fetchState(activeSandbox);
        } else if (evt.type === 'approval') {
          void fetchApprovals();
        } else if (evt.type === 'chaos') {
          void api.getChaos().then(setChaos).catch(() => undefined);
        } else if (evt.type === 'policy') {
          void api.getPolicies().then(setPolicies).catch(() => undefined);
        } else if (evt.type === 'twin') {
          void fetchTwins();
        } else if (evt.type === 'run') {
          void api.getRuns().then(setRuns).catch(() => undefined);
        }
      },
      (status) => {
        setSseStatus(status);
        if (status === 'connected') {
          setOffline(false);
        }
      },
    );

    return unsubscribe;
  }, [activeSandbox, fetchApprovals, fetchSandboxes, fetchState, fetchTwins]);

  const handleSelectSandbox = (id: string) => {
    setActiveSandbox(id);
    void fetchState(id);
  };

  const handleTakeSnapshot = async (label: string) => {
    try {
      await api.takeSnapshot(activeSandbox, label);
      await fetchSandboxes();
      notify('success', `Snapshot "${label}" captured`, `Sandbox: ${activeSandbox}`);
    } catch (err) {
      notify(
        'error',
        'Snapshot failed',
        err instanceof Error ? err.message : 'Unable to capture snapshot',
      );
    }
  };

  const handleResetSandbox = async (label?: string) => {
    try {
      await api.resetSandbox(activeSandbox, label ?? 'baseline');
      await Promise.all([fetchSandboxes(), fetchState(activeSandbox), fetchTraces()]);
      notify(
        'success',
        'Sandbox reset complete',
        label ? `Restored snapshot "${label}"` : 'Restored to baseline state',
      );
    } catch (err) {
      notify(
        'error',
        'Reset failed',
        err instanceof Error ? err.message : 'Unable to reset sandbox',
      );
    }
  };

  const handleClearTraces = async () => {
    try {
      await api.clearTraces();
      setTraces([]);
      notify('info', 'Traces cleared');
    } catch (err) {
      notify('error', 'Failed to clear traces', err instanceof Error ? err.message : undefined);
    }
  };

  const handleSaveChaos = async (next: ChaosConfig) => {
    try {
      const saved = await api.saveChaos(next);
      setChaos(saved);
      notify(
        'success',
        'Chaos configuration updated',
        `${saved.rules.filter((r) => r.enabled).length} active rule(s), seed=${saved.seed}`,
      );
    } catch (err) {
      notify('error', 'Failed to save chaos rules', err instanceof Error ? err.message : undefined);
    }
  };

  const handleSavePolicy = async (yaml: string) => {
    try {
      const saved = await api.savePolicies(yaml);
      setPolicies(saved);
      notify('success', 'Policy guardrail saved', `${saved.rules.length} rule(s) active`);
    } catch (err) {
      notify('error', 'Failed to save policy', err instanceof Error ? err.message : undefined);
    }
  };

  const handleResolveApproval = async (id: string, decision: 'approve' | 'deny') => {
    try {
      await api.resolveApproval(id, decision);
      await fetchApprovals();
      notify(
        decision === 'approve' ? 'success' : 'warning',
        `Approval ${decision === 'approve' ? 'approved' : 'denied'}`,
        `Request ${id}`,
      );
    } catch (err) {
      notify('error', 'Failed to resolve approval', err instanceof Error ? err.message : undefined);
    }
  };

  const pendingApprovalsCount = approvals.filter((a) => a.status === 'pending').length;
  const activeChaosCount = chaos.rules.filter((r) => r.enabled).length;
  const totalLocalTwins = (twins.builtin.length || 4) + twins.compiled.length;

  const tabs: Array<{
    id: ActiveTab;
    label: string;
    icon: typeof Activity;
    badge?: string | number;
    badgeTone?: 'default' | 'amber' | 'emerald';
  }> = [
    {
      id: 'traces',
      label: 'Trace Timeline',
      icon: Activity,
      badge: traces.length > 0 ? traces.length : undefined,
    },
    {
      id: 'state',
      label: 'State & Diff',
      icon: Database,
      badge: snapshots.length > 0 ? `${snapshots.length} snap` : undefined,
    },
    {
      id: 'chaos',
      label: 'Chaos & Injection',
      icon: Flame,
      badge: activeChaosCount > 0 ? activeChaosCount : undefined,
      badgeTone: 'amber',
    },
    {
      id: 'policy',
      label: 'Policy & Approvals',
      icon: Shield,
      badge: pendingApprovalsCount > 0 ? pendingApprovalsCount : undefined,
      badgeTone: pendingApprovalsCount > 0 ? 'amber' : 'default',
    },
    {
      id: 'arena',
      label: 'Model A/B Arena',
      icon: GitCompare,
      badgeTone: 'emerald',
    },
    {
      id: 'compiler',
      label: 'Spec-to-Twin',
      icon: FileCode2,
      badge: twins.compiled.length > 0 ? twins.compiled.length : undefined,
      badgeTone: 'emerald',
    },
    {
      id: 'catalog',
      label: 'Twins & Cloud',
      icon: Cloud,
      badge: totalLocalTwins,
      badgeTone: 'emerald',
    },
  ];

  return (
    <div className="min-h-screen bg-[#090b10] text-zinc-100 flex flex-col">
      <Header
        health={health}
        sseStatus={sseStatus}
        offline={offline}
        sandboxes={sandboxes}
        activeSandbox={activeSandbox}
        snapshots={snapshots}
        onSelectSandbox={handleSelectSandbox}
        onTakeSnapshot={handleTakeSnapshot}
        onResetSandbox={handleResetSandbox}
        onOpenShare={() => setShareOpen(true)}
      />

      {/* Primary Tab Navigation */}
      <nav className="border-b border-zinc-800/80 bg-[#0b0e15]/80">
        <div className="max-w-[1600px] mx-auto px-4 lg:px-6 flex items-center gap-1 overflow-x-auto">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`relative inline-flex items-center gap-2 px-3.5 py-3 text-xs font-medium whitespace-nowrap transition-colors cursor-pointer ${
                  isActive ? 'text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <Icon
                  className={`w-3.5 h-3.5 ${
                    isActive ? 'text-emerald-400' : 'text-zinc-500'
                  }`}
                />
                <span>{tab.label}</span>
                {tab.badge !== undefined && (
                  <span
                    className={`px-1.5 py-0.2 rounded-full text-[10px] font-mono ${
                      tab.badgeTone === 'amber'
                        ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                        : tab.badgeTone === 'emerald'
                          ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                          : 'bg-zinc-800 text-zinc-300'
                    }`}
                  >
                    {tab.badge}
                  </span>
                )}
                {isActive && (
                  <span className="absolute bottom-0 inset-x-2 h-0.5 rounded-full bg-emerald-400" />
                )}
              </button>
            );
          })}
        </div>
      </nav>

      {/* Main Content */}
      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 lg:px-6 py-5 space-y-4">
        {offline && (
          <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-xs text-rose-200">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
              <div>
                <span className="font-semibold">TwinBox Engine unreachable at /api/v1.</span>{' '}
                Start the server with <code className="text-rose-100">twinbox up</code> and click retry.
              </div>
            </div>
            <button
              type="button"
              onClick={() => void hydrateAll()}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-xs font-medium text-rose-100 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Reconnect</span>
            </button>
          </div>
        )}

        {activeTab === 'traces' && (
          <TraceTimelineView
            traces={traces}
            loading={loading}
            onRefresh={() => void fetchTraces()}
            onClear={handleClearTraces}
          />
        )}

        {activeTab === 'state' && (
          <StateDiffView
            sandboxId={activeSandbox}
            stateData={stateData}
            snapshots={snapshots}
            loading={loading}
            onRefreshState={() => void fetchState(activeSandbox)}
            onTakeSnapshot={handleTakeSnapshot}
            onNotify={notify}
          />
        )}

        {activeTab === 'chaos' && (
          <ChaosWorkbenchView
            config={chaos}
            loading={loading}
            onSave={handleSaveChaos}
          />
        )}

        {activeTab === 'policy' && (
          <PolicyGuardView
            policies={policies}
            approvals={approvals}
            loading={loading}
            onSavePolicy={handleSavePolicy}
            onRefreshApprovals={() => void fetchApprovals()}
            onResolveApproval={handleResolveApproval}
            onNotify={notify}
          />
        )}

        {activeTab === 'arena' && <ArenaView onNotify={notify} />}

        {activeTab === 'compiler' && (
          <SpecCompilerView
            compiledTwins={twins.compiled}
            onTwinCompiled={() => {
              void fetchTwins();
              void fetchState(activeSandbox);
            }}
            onNotify={notify}
          />
        )}

        {activeTab === 'catalog' && (
          <TwinsCloudView
            twins={twins}
            cloudStatus={cloudStatus}
            onCloudStatusChange={setCloudStatus}
            onOpenShare={() => setShareOpen(true)}
            onNotify={notify}
          />
        )}
      </main>

      {/* Share Trace Modal */}
      <ShareModal
        open={shareOpen}
        onClose={() => setShareOpen(false)}
        cloudStatus={cloudStatus}
        runs={runs}
        onCloudStatusChange={setCloudStatus}
        onNotify={notify}
      />

      {/* Toast Notifications */}
      {toasts.length > 0 && (
        <div className="fixed bottom-4 right-4 z-50 space-y-2 max-w-sm w-full pointer-events-none">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`pointer-events-auto rounded-xl border px-3.5 py-2.5 shadow-xl backdrop-blur-md flex items-start justify-between gap-2 text-xs ${
                t.kind === 'success'
                  ? 'bg-emerald-950/90 border-emerald-500/40 text-emerald-100'
                  : t.kind === 'error'
                    ? 'bg-rose-950/90 border-rose-500/40 text-rose-100'
                    : t.kind === 'warning'
                      ? 'bg-amber-950/90 border-amber-500/40 text-amber-100'
                      : 'bg-zinc-900/95 border-zinc-700 text-zinc-100'
              }`}
            >
              <div className="min-w-0">
                <div className="font-semibold">{t.title}</div>
                {t.detail && (
                  <div className="text-[11px] opacity-80 mt-0.5 break-all">{t.detail}</div>
                )}
              </div>
              <button
                type="button"
                onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
                className="opacity-60 hover:opacity-100 cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
export default App;
