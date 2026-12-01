import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Clock,
  Flame,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Trash2,
} from 'lucide-react';
import type { TraceEntry } from '../types';
import { JsonViewer } from '../components/JsonViewer';

interface TraceTimelineViewProps {
  traces: TraceEntry[];
  loading: boolean;
  onRefresh: () => void;
  onClear: () => Promise<void>;
}

function formatTime(ts: number): string {
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return '--:--:--';
  }
}

function getChaosBadge(chaos: string | null | undefined, statusCode: number) {
  const text = (chaos ?? '').toLowerCase();
  if (!text && statusCode !== 429) return null;

  if (text.includes('prompt') || text.includes('inject')) {
    return {
      label: 'PROMPT INJECTION',
      className: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/35',
    };
  }
  if (text.includes('429') || text.includes('rate') || statusCode === 429) {
    return {
      label: '429 INJECTED',
      className: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    };
  }
  if (text.includes('503') || text.includes('outage') || text.includes('error')) {
    return {
      label: '503 OUTAGE',
      className: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    };
  }
  if (text.includes('latency') || text.includes('delay')) {
    return {
      label: 'LATENCY SPIKE',
      className: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
    };
  }
  return {
    label: chaos!.toUpperCase(),
    className: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  };
}

function PolicyBadge({ decision }: { decision: string | null | undefined }) {
  if (!decision) return null;
  const d = decision.toLowerCase();
  if (d === 'deny' || d === 'denied' || d === 'block') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/35">
        <ShieldAlert className="w-3 h-3" />
        DENY
      </span>
    );
  }
  if (d.includes('approval') || d === 'pending') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/35">
        <ShieldQuestion className="w-3 h-3" />
        APPROVAL
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35">
      <ShieldCheck className="w-3 h-3" />
      ALLOW
    </span>
  );
}

function StatusPill({ status }: { status: number }) {
  const cls =
    status >= 500
      ? 'text-rose-300 bg-rose-500/15 border-rose-500/30'
      : status === 429
        ? 'text-amber-300 bg-amber-500/15 border-amber-500/30'
        : status >= 400
          ? 'text-orange-300 bg-orange-500/15 border-orange-500/30'
          : 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30';

  return (
    <span className={`px-1.5 py-0.5 rounded text-[11px] font-mono font-semibold border ${cls}`}>
      {status}
    </span>
  );
}

export function TraceTimelineView({
  traces,
  loading,
  onRefresh,
  onClear,
}: TraceTimelineViewProps) {
  const [query, setQuery] = useState('');
  const [protocolFilter, setProtocolFilter] = useState<'ALL' | 'HTTP' | 'MCP'>('ALL');
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [clearing, setClearing] = useState(false);

  const stats = useMemo(() => {
    const total = traces.length;
    const mcp = traces.filter((t) => t.protocol === 'MCP').length;
    const chaos = traces.filter((t) => Boolean(t.chaosApplied) || t.statusCode === 429).length;
    const denied = traces.filter((t) => t.policyDecision === 'deny').length;
    const avgLatency =
      total > 0 ? Math.round(traces.reduce((acc, t) => acc + (t.latencyMs || 0), 0) / total) : 0;
    return { total, mcp, chaos, denied, avgLatency };
  }, [traces]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...traces]
      .sort((a, b) => b.seq - a.seq)
      .filter((t) => {
        if (protocolFilter !== 'ALL' && t.protocol !== protocolFilter) return false;
        if (onlyIssues) {
          const isIssue =
            t.statusCode >= 400 ||
            Boolean(t.chaosApplied) ||
            t.policyDecision === 'deny' ||
            t.policyDecision === 'require_approval';
          if (!isIssue) return false;
        }
        if (!q) return true;
        return (
          t.operation.toLowerCase().includes(q) ||
          t.twin.toLowerCase().includes(q) ||
          t.method.toLowerCase().includes(q) ||
          (t.chaosApplied ?? '').toLowerCase().includes(q) ||
          (t.policyRuleId ?? '').toLowerCase().includes(q)
        );
      });
  }, [traces, query, protocolFilter, onlyIssues]);

  const handleClear = async () => {
    setClearing(true);
    try {
      await onClear();
      setExpandedSeq(null);
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Total Calls</div>
          <div className="mt-1 text-xl font-semibold font-mono text-zinc-100">{stats.total}</div>
        </div>
        <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">MCP Tool Calls</div>
          <div className="mt-1 text-xl font-semibold font-mono text-sky-300">{stats.mcp}</div>
        </div>
        <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Chaos Triggers</div>
          <div className="mt-1 text-xl font-semibold font-mono text-amber-300">{stats.chaos}</div>
        </div>
        <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Policy Denials</div>
          <div className="mt-1 text-xl font-semibold font-mono text-rose-300">{stats.denied}</div>
        </div>
        <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3.5 col-span-2 md:col-span-1">
          <div className="text-[11px] uppercase tracking-wider text-zinc-500">Avg Latency</div>
          <div className="mt-1 text-xl font-semibold font-mono text-emerald-300">
            {stats.avgLatency}
            <span className="text-xs text-zinc-500 ml-1">ms</span>
          </div>
        </div>
      </div>

      {/* Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[240px]">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by twin, route, MCP tool, policy rule..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/50"
            />
          </div>

          <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5 text-xs">
            {(['ALL', 'MCP', 'HTTP'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setProtocolFilter(p)}
                className={`px-2.5 py-1 rounded-md font-mono text-[11px] transition-colors cursor-pointer ${
                  protocolFilter === p
                    ? 'bg-zinc-800 text-zinc-100'
                    : 'text-zinc-500 hover:text-zinc-300'
                }`}
              >
                {p}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setOnlyIssues((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs transition-colors cursor-pointer ${
              onlyIssues
                ? 'bg-amber-500/15 border-amber-500/40 text-amber-200'
                : 'bg-zinc-950 border-zinc-800 text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Chaos / Policy Alerts</span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs text-zinc-300 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            disabled={clearing || traces.length === 0}
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-rose-500/15 disabled:opacity-40 border border-zinc-800 hover:border-rose-500/40 text-xs text-zinc-300 hover:text-rose-200 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
        </div>
      </div>

      {/* Trace Stream List */}
      <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <div className="w-11 h-11 rounded-xl bg-zinc-900 border border-zinc-800 flex items-center justify-center mx-auto">
              <Activity className="w-5 h-5 text-zinc-500" />
            </div>
            <div>
              <div className="text-sm font-medium text-zinc-200">
                {traces.length === 0
                  ? 'Waiting for live agent traffic'
                  : 'No traces match current filters'}
              </div>
              <p className="text-xs text-zinc-500 mt-1 max-w-md mx-auto">
                Point your AI agent or MCP client at <code className="text-emerald-400">POST /mcp</code> or REST twin endpoints under <code className="text-sky-400">/twins/*</code>. Events stream here in real time via SSE.
              </p>
            </div>
          </div>
        ) : (
          <div className="divide-y divide-zinc-800/70">
            {filtered.map((trace) => {
              const isOpen = expandedSeq === trace.seq;
              const chaosBadge = getChaosBadge(trace.chaosApplied, trace.statusCode);

              return (
                <div key={`${trace.seq}-${trace.timestampMs}`} className="group">
                  <button
                    type="button"
                    onClick={() => setExpandedSeq(isOpen ? null : trace.seq)}
                    className={`w-full text-left px-4 py-3 flex flex-wrap items-center gap-3 hover:bg-zinc-900/60 transition-colors cursor-pointer ${
                      isOpen ? 'bg-zinc-900/50' : ''
                    }`}
                  >
                    <span className="text-zinc-500">
                      {isOpen ? (
                        <ChevronDown className="w-4 h-4" />
                      ) : (
                        <ChevronRight className="w-4 h-4" />
                      )}
                    </span>

                    <span className="text-[11px] font-mono text-zinc-500 w-10">
                      #{trace.seq}
                    </span>

                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border ${
                        trace.protocol === 'MCP'
                          ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                          : 'bg-zinc-800 text-zinc-300 border-zinc-700'
                      }`}
                    >
                      {trace.protocol}
                    </span>

                    <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-zinc-900 border border-zinc-800 text-zinc-300">
                      {trace.twin}
                    </span>

                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <span className="text-[11px] font-mono font-semibold text-zinc-400">
                        {trace.method}
                      </span>
                      <span className="text-xs font-mono text-zinc-100 truncate">
                        {trace.operation}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap justify-end">
                      {chaosBadge && (
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${chaosBadge.className}`}
                        >
                          <Flame className="w-3 h-3" />
                          {chaosBadge.label}
                        </span>
                      )}

                      <PolicyBadge decision={trace.policyDecision} />

                      <StatusPill status={trace.statusCode} />

                      <span className="inline-flex items-center gap-1 text-[11px] font-mono text-zinc-500 w-16 justify-end">
                        <Clock className="w-3 h-3" />
                        {trace.latencyMs}ms
                      </span>

                      <span className="text-[11px] font-mono text-zinc-600 hidden sm:inline w-16 text-right">
                        {formatTime(trace.timestampMs)}
                      </span>
                    </div>
                  </button>

                  {isOpen && (
                    <div className="px-4 pb-4 pt-2 bg-[#090c13] border-t border-zinc-800/60 space-y-3">
                      {(trace.policyRuleId || trace.policyMessage || trace.chaosApplied) && (
                        <div className="flex flex-wrap gap-2 text-xs">
                          {trace.chaosApplied && (
                            <div className="px-3 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-200 font-mono">
                              Chaos: {trace.chaosApplied}
                            </div>
                          )}
                          {(trace.policyRuleId || trace.policyMessage) && (
                            <div
                              className={`px-3 py-1.5 rounded-lg border font-mono ${
                                trace.policyDecision === 'deny'
                                  ? 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                              }`}
                            >
                              Policy {trace.policyRuleId ? `[${trace.policyRuleId}]` : ''}{' '}
                              {trace.policyMessage ?? ''}
                            </div>
                          )}
                        </div>
                      )}

                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                        <JsonViewer
                          title="Request Payload"
                          data={trace.request}
                          emptyText="Empty request body"
                        />
                        <JsonViewer
                          title="Response Payload"
                          data={trace.response}
                          emptyText="Empty response body"
                        />
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
