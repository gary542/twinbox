import { useEffect, useMemo, useState } from 'react';
import {
  Camera,
  Database,
  GitCompare,
  Minus,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Table2,
} from 'lucide-react';
import { api } from '../api/client';
import type { SandboxDiffResponse, SandboxStateResponse, SnapshotInfo } from '../types';
import { JsonViewer } from '../components/JsonViewer';

interface StateDiffViewProps {
  sandboxId: string;
  stateData: SandboxStateResponse | null;
  snapshots: SnapshotInfo[];
  loading: boolean;
  onRefreshState: () => void;
  onTakeSnapshot: (label: string) => Promise<void>;
  onNotify: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}

function summarizeCell(val: unknown): string {
  if (val === null || val === undefined) return '—';
  if (typeof val === 'string') return val.length > 72 ? `${val.slice(0, 72)}…` : val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  const s = JSON.stringify(val);
  return s.length > 72 ? `${s.slice(0, 72)}…` : s;
}

export function StateDiffView({
  sandboxId,
  stateData,
  snapshots,
  loading,
  onRefreshState,
  onTakeSnapshot,
  onNotify,
}: StateDiffViewProps) {
  const [subMode, setSubMode] = useState<'tables' | 'diff'>('tables');
  const [selectedTable, setSelectedTable] = useState<string>('');
  const [searchText, setSearchText] = useState('');
  const [selectedRow, setSelectedRow] = useState<Record<string, unknown> | null>(null);

  const [diffFrom, setDiffFrom] = useState<string>('');
  const [diffData, setDiffData] = useState<SandboxDiffResponse | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);

  const tableEntries = useMemo(() => {
    const tables = stateData?.tables ?? {};
    return Object.entries(tables).sort(([a], [b]) => a.localeCompare(b));
  }, [stateData]);

  useEffect(() => {
    if (tableEntries.length > 0 && (!selectedTable || !stateData?.tables[selectedTable])) {
      const nonEmpty = tableEntries.find(([, rows]) => rows.length > 0);
      setSelectedTable(nonEmpty ? nonEmpty[0] : tableEntries[0][0]);
    }
  }, [tableEntries, selectedTable, stateData]);

  useEffect(() => {
    if (snapshots.length > 0 && !diffFrom) {
      setDiffFrom(snapshots[0].label);
    }
  }, [snapshots, diffFrom]);

  const loadDiff = async (label: string) => {
    if (!label) return;
    setDiffLoading(true);
    try {
      const res = await api.getSandboxDiff(sandboxId, label);
      setDiffData(res);
    } catch (err) {
      onNotify(
        'error',
        'Failed to compute state diff',
        err instanceof Error ? err.message : String(err),
      );
    } finally {
      setDiffLoading(false);
    }
  };

  useEffect(() => {
    if (subMode === 'diff' && diffFrom) {
      void loadDiff(diffFrom);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subMode, diffFrom, sandboxId]);

  const activeRows = useMemo(() => {
    const rows = stateData?.tables[selectedTable] ?? [];
    const q = searchText.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((row) => JSON.stringify(row).toLowerCase().includes(q));
  }, [stateData, selectedTable, searchText]);

  const columns = useMemo(() => {
    if (activeRows.length === 0) return [];
    const set = new Set<string>();
    for (const row of activeRows.slice(0, 25)) {
      Object.keys(row).forEach((k) => set.add(k));
    }
    return Array.from(set).slice(0, 7);
  }, [activeRows]);

  const diffSummary = useMemo(() => {
    if (!diffData) return { added: 0, modified: 0, removed: 0 };
    let added = 0;
    let modified = 0;
    let removed = 0;
    for (const t of Object.values(diffData.tables)) {
      added += t.added.length;
      modified += t.modified.length;
      removed += t.removed.length;
    }
    return { added, modified, removed };
  }, [diffData]);

  return (
    <div className="space-y-4">
      {/* Mode Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3">
        <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5">
          <button
            type="button"
            onClick={() => setSubMode('tables')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              subMode === 'tables'
                ? 'bg-zinc-800 text-zinc-100'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Database className="w-3.5 h-3.5 text-sky-400" />
            <span>Live SQLite State</span>
          </button>
          <button
            type="button"
            onClick={() => setSubMode('diff')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              subMode === 'diff'
                ? 'bg-zinc-800 text-zinc-100'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <GitCompare className="w-3.5 h-3.5 text-emerald-400" />
            <span>Diff vs Snapshot</span>
            {snapshots.length > 0 && (
              <span className="ml-1 px-1.5 py-0.2 rounded-full text-[10px] font-mono bg-zinc-900 text-zinc-400">
                {snapshots.length}
              </span>
            )}
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() =>
              void onTakeSnapshot(`snap-${new Date().toISOString().slice(11, 19).replace(/:/g, '')}`)
            }
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs text-zinc-200 cursor-pointer"
          >
            <Camera className="w-3.5 h-3.5 text-sky-400" />
            <span>Quick Snapshot</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onRefreshState();
              if (subMode === 'diff' && diffFrom) void loadDiff(diffFrom);
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs text-zinc-300 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading || diffLoading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {subMode === 'tables' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          {/* Table Sidebar */}
          <div className="lg:col-span-3 rounded-xl border border-zinc-800/90 bg-[#0d111a] p-3 space-y-1.5 h-fit">
            <div className="px-2 py-1 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              SQLite Tables ({tableEntries.length})
            </div>
            {tableEntries.length === 0 ? (
              <div className="px-2 py-6 text-xs text-zinc-500 text-center">
                No tables returned from sandbox state.
              </div>
            ) : (
              tableEntries.map(([name, rows]) => {
                const active = name === selectedTable;
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => {
                      setSelectedTable(name);
                      setSelectedRow(null);
                    }}
                    className={`w-full flex items-center justify-between px-2.5 py-2 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
                      active
                        ? 'bg-emerald-500/15 text-emerald-200 border border-emerald-500/30'
                        : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900/70 border border-transparent'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 truncate">
                      <Table2 className="w-3.5 h-3.5 shrink-0 opacity-75" />
                      <span className="truncate">{name}</span>
                    </span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] ${
                        rows.length > 0
                          ? 'bg-zinc-800 text-zinc-200'
                          : 'bg-zinc-900 text-zinc-600'
                      }`}
                    >
                      {rows.length}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          {/* Table Data Explorer */}
          <div className="lg:col-span-9 space-y-4">
            <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-zinc-800/80">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono font-semibold text-zinc-100">
                    {selectedTable || 'Select a table'}
                  </span>
                  <span className="text-[11px] font-mono text-zinc-500">
                    ({activeRows.length} rows)
                  </span>
                </div>
                <div className="relative w-64">
                  <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={searchText}
                    onChange={(e) => setSearchText(e.target.value)}
                    placeholder="Filter rows..."
                    className="w-full pl-8 pr-2.5 py-1 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/50"
                  />
                </div>
              </div>

              {activeRows.length === 0 ? (
                <div className="py-12 text-center text-xs text-zinc-500">
                  Table <code className="text-zinc-300">{selectedTable}</code> has no matching rows.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-zinc-800/80 bg-zinc-900/40">
                        {columns.map((col) => (
                          <th
                            key={col}
                            className="px-3 py-2 text-[11px] font-mono font-medium text-zinc-400 whitespace-nowrap"
                          >
                            {col}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-800/60">
                      {activeRows.map((row, idx) => {
                        const isSelected = selectedRow === row;
                        return (
                          <tr
                            key={idx}
                            onClick={() => setSelectedRow(isSelected ? null : row)}
                            className={`cursor-pointer transition-colors ${
                              isSelected ? 'bg-emerald-500/10' : 'hover:bg-zinc-900/50'
                            }`}
                          >
                            {columns.map((col) => (
                              <td
                                key={col}
                                className="px-3 py-2 text-xs font-mono text-zinc-300 max-w-[260px] truncate"
                              >
                                {summarizeCell(row[col])}
                              </td>
                            ))}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {selectedRow && (
              <JsonViewer
                title={`Row Inspector — ${selectedTable}`}
                data={selectedRow}
                maxHeight="360px"
              />
            )}
          </div>
        </div>
      ) : (
        /* Diff vs Snapshot View */
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/90 bg-[#0d111a] p-4">
            <div className="flex flex-wrap items-center gap-3">
              <label className="text-xs font-medium text-zinc-300">Compare live state against:</label>
              <select
                value={diffFrom}
                onChange={(e) => setDiffFrom(e.target.value)}
                className="px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100 focus:outline-none focus:border-emerald-500/50"
              >
                {snapshots.length === 0 ? (
                  <option value="">No snapshots captured yet</option>
                ) : (
                  snapshots.map((snap) => (
                    <option key={snap.label} value={snap.label}>
                      {snap.label}
                    </option>
                  ))
                )}
              </select>
              {diffFrom && (
                <button
                  type="button"
                  onClick={() => void loadDiff(diffFrom)}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-xs font-medium text-emerald-200 cursor-pointer"
                >
                  Compute Diff
                </button>
              )}
            </div>

            <div className="flex items-center gap-2 text-xs font-mono">
              <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                +{diffSummary.added} added
              </span>
              <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                ~{diffSummary.modified} modified
              </span>
              <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                -{diffSummary.removed} removed
              </span>
            </div>
          </div>

          {snapshots.length === 0 ? (
            <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-12 text-center space-y-3">
              <GitCompare className="w-6 h-6 text-zinc-500 mx-auto" />
              <div className="text-sm font-medium text-zinc-200">No snapshots available yet</div>
              <p className="text-xs text-zinc-500 max-w-md mx-auto">
                Take a snapshot before running your agent so TwinBox can compute exact SQLite row-level diffs and roll back in milliseconds.
              </p>
              <button
                type="button"
                onClick={() => void onTakeSnapshot('baseline')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/40 text-xs font-medium text-sky-200 cursor-pointer"
              >
                <Camera className="w-3.5 h-3.5" />
                <span>Capture &ldquo;baseline&rdquo; Snapshot</span>
              </button>
            </div>
          ) : !diffData ||
            Object.values(diffData.tables).every(
              (t) => t.added.length === 0 && t.modified.length === 0 && t.removed.length === 0,
            ) ? (
            <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-12 text-center text-xs text-zinc-400">
              Live sandbox state is identical to snapshot <code className="text-emerald-300">{diffFrom}</code>. Mutate a twin (create an issue, refund, or Slack message) to inspect row-level diffs here.
            </div>
          ) : (
            <div className="space-y-4">
              {Object.entries(diffData.tables)
                .filter(
                  ([, t]) =>
                    t.added.length > 0 || t.modified.length > 0 || t.removed.length > 0,
                )
                .map(([tableName, t]) => (
                  <div
                    key={tableName}
                    className="rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden"
                  >
                    <div className="flex items-center justify-between px-4 py-2.5 border-b border-zinc-800 bg-zinc-900/40">
                      <span className="text-xs font-mono font-semibold text-zinc-100">
                        {tableName}
                      </span>
                      <div className="flex items-center gap-2 text-[11px] font-mono">
                        {t.added.length > 0 && (
                          <span className="text-emerald-400">+{t.added.length}</span>
                        )}
                        {t.modified.length > 0 && (
                          <span className="text-amber-400">~{t.modified.length}</span>
                        )}
                        {t.removed.length > 0 && (
                          <span className="text-rose-400">-{t.removed.length}</span>
                        )}
                      </div>
                    </div>

                    <div className="p-4 space-y-3">
                      {t.added.map((row, i) => (
                        <div
                          key={`add-${i}`}
                          className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3"
                        >
                          <div className="flex items-center gap-1.5 text-[11px] font-mono font-semibold text-emerald-300 mb-1.5">
                            <Plus className="w-3.5 h-3.5" />
                            <span>ADDED ROW</span>
                          </div>
                          <pre className="text-xs font-mono text-emerald-100/90 overflow-x-auto">
                            {JSON.stringify(row, null, 2)}
                          </pre>
                        </div>
                      ))}

                      {t.modified.map((item, i) => (
                        <div
                          key={`mod-${i}`}
                          className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3"
                        >
                          <div className="flex items-center gap-1.5 text-[11px] font-mono font-semibold text-amber-300 mb-2">
                            <Pencil className="w-3.5 h-3.5" />
                            <span>MODIFIED ROW</span>
                          </div>
                          {item.before && item.after ? (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                              <JsonViewer title="Before (Snapshot)" data={item.before} maxHeight="220px" />
                              <JsonViewer title="After (Live)" data={item.after} maxHeight="220px" />
                            </div>
                          ) : (
                            <pre className="text-xs font-mono text-amber-100/90 overflow-x-auto">
                              {JSON.stringify(item, null, 2)}
                            </pre>
                          )}
                        </div>
                      ))}

                      {t.removed.map((row, i) => (
                        <div
                          key={`rem-${i}`}
                          className="rounded-lg border border-rose-500/30 bg-rose-500/5 p-3"
                        >
                          <div className="flex items-center gap-1.5 text-[11px] font-mono font-semibold text-rose-300 mb-1.5">
                            <Minus className="w-3.5 h-3.5" />
                            <span>REMOVED ROW</span>
                          </div>
                          <pre className="text-xs font-mono text-rose-100/90 overflow-x-auto">
                            {JSON.stringify(row, null, 2)}
                          </pre>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
