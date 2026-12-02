import { useEffect, useState } from 'react';
import { Award, Download, GitCompare, Play, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import type { ArenaReport, ToastMessage } from '../types';

interface Props {
  onNotify: (kind: ToastMessage['kind'], title: string, detail?: string) => void;
}

export function ArenaView({ onNotify }: Props) {
  const [runs, setRuns] = useState<ArenaReport[]>([]);
  const [selected, setSelected] = useState<ArenaReport | null>(null);
  const [running, setRunning] = useState(false);
  const [trials, setTrials] = useState(6);
  const [concurrency, setConcurrency] = useState(3);

  const loadRuns = async () => {
    try {
      const list = await api.getArenaRuns();
      setRuns(list);
      if (!selected && list[0]) {
        setSelected(list[0]);
      }
    } catch {
      // ignore on offline
    }
  };

  useEffect(() => {
    void loadRuns();
  }, []);

  const handleRunDemo = async () => {
    setRunning(true);
    try {
      const report = await api.runArena({
        demo: true,
        trials,
        concurrency,
        k: Math.min(5, trials),
      });
      setSelected(report);
      setRuns((prev) => [report, ...prev]);
      onNotify(
        'success',
        `Arena ${report.arenaId} complete`,
        report.winner ? `Winner: ${report.winner}` : 'No zero-violation winner',
      );
    } catch (err) {
      onNotify('error', 'Arena run failed', err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const downloadScorecard = () => {
    if (!selected) return;
    const blob = new Blob([JSON.stringify(selected, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${selected.arenaId}-scorecard.json`;
    a.click();
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <GitCompare className="w-4 h-4 text-emerald-400" />
            <span>Counterfactual Model A/B Arena &amp; Monte Carlo Tail-Risk</span>
          </div>
          <p className="text-xs text-zinc-400">
            Forks identical SQLite baselines across paired Common Random Number seeds to measure{' '}
            <code className="text-emerald-300">pass@1</code>,{' '}
            <code className="text-sky-300">pass^k</code> consistency,{' '}
            <code className="text-amber-300">fail@1,000</code> (Wilson 95% CI), and row-level State-Diff divergence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-zinc-400 bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5">
            <span>Trials</span>
            <input
              type="number"
              min={2}
              max={50}
              value={trials}
              onChange={(e) => setTrials(Math.max(2, Math.min(50, Number(e.target.value) || 6)))}
              className="w-12 bg-transparent font-mono text-zinc-100 text-right outline-none"
            />
          </label>
          <label className="flex items-center gap-1.5 text-xs text-zinc-400 bg-zinc-950 border border-zinc-800 rounded-lg px-2.5 py-1.5">
            <span>Workers</span>
            <input
              type="number"
              min={1}
              max={8}
              value={concurrency}
              onChange={(e) => setConcurrency(Math.max(1, Math.min(8, Number(e.target.value) || 3)))}
              className="w-10 bg-transparent font-mono text-zinc-100 text-right outline-none"
            />
          </label>
          <button
            type="button"
            disabled={running}
            onClick={() => void handleRunDemo()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-zinc-950 text-xs font-semibold cursor-pointer"
          >
            {running ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
            <span>{running ? 'Running Paired Trials...' : 'Run Demo A/B Arena'}</span>
          </button>
          {selected && (
            <button
              type="button"
              onClick={downloadScorecard}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-zinc-200 text-xs font-medium cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export JSON</span>
            </button>
          )}
        </div>
      </div>

      {runs.length > 1 && (
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          {runs.map((r) => (
            <button
              key={r.arenaId}
              type="button"
              onClick={() => setSelected(r)}
              className={`px-3 py-1.5 rounded-lg border text-xs font-mono whitespace-nowrap cursor-pointer ${
                selected?.arenaId === r.arenaId
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                  : 'border-zinc-800 bg-[#0d111a] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {r.arenaId} · {r.scenarioName} ({r.trialsPerCandidate}x{r.candidates.length})
            </button>
          ))}
        </div>
      )}

      {!selected ? (
        <div className="rounded-xl border border-dashed border-zinc-800 bg-[#0d111a]/60 p-10 text-center space-y-2">
          <div className="text-sm font-medium text-zinc-200">No Counterfactual Arena runs yet</div>
          <p className="text-xs text-zinc-400">
            Click <strong>Run Demo A/B Arena</strong> above, or run{' '}
            <code className="text-emerald-300">twinbox arena examples/model-ab-arena/candidates.yaml</code> from your terminal.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {/* Winner Verdict Banner */}
          <div
            className={`rounded-xl border p-4 flex flex-wrap items-center justify-between gap-3 ${
              selected.winner
                ? 'border-emerald-500/40 bg-emerald-500/10'
                : 'border-amber-500/40 bg-amber-500/10'
            }`}
          >
            <div className="flex items-center gap-3">
              {selected.winner ? (
                <Award className="w-6 h-6 text-emerald-300 shrink-0" />
              ) : (
                <ShieldAlert className="w-6 h-6 text-amber-300 shrink-0" />
              )}
              <div>
                <div className="text-xs font-mono uppercase text-zinc-300">
                  Scenario: {selected.scenarioName} · {selected.trialsPerCandidate} Paired Seeds (Base {selected.baseSeed}) · {selected.durationMs}ms
                </div>
                <div className="text-sm font-bold text-zinc-100 mt-0.5">{selected.verdictReason}</div>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-zinc-950/70 border border-zinc-700 text-zinc-200">
              {selected.arenaId}
            </span>
          </div>

          {/* Side-by-Side Candidate Scorecards */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {selected.candidates.map((c) => {
              const isWinner = selected.winner === c.name;
              const passPct = Math.round(c.passAt1 * 100);
              const powKPct = Math.round(c.passPowK * 100);
              const diffEntries = Object.entries(c.dominantStateDiffCounts || {});
              return (
                <div
                  key={c.name}
                  className={`rounded-xl border p-4 space-y-3 bg-[#0d111a] ${
                    isWinner
                      ? 'border-emerald-500/50 shadow-[0_0_24px_rgba(16,185,129,0.08)]'
                      : c.criticalViolations > 0
                        ? 'border-rose-500/35'
                        : 'border-zinc-800'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-bold text-zinc-100">{c.name}</span>
                        {isWinner && (
                          <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono text-[10px] uppercase">
                            Winner
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-400">{c.model}</div>
                    </div>
                    {c.criticalViolations === 0 ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-mono text-[10px]">
                        <ShieldCheck className="w-3 h-3" /> 0 viol
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/35 font-mono text-[10px]">
                        <ShieldAlert className="w-3 h-3" /> {c.criticalViolations} viol
                      </span>
                    )}
                  </div>

                  {/* Reliability Bars */}
                  <div className="space-y-2 text-xs font-mono">
                    <div>
                      <div className="flex justify-between text-[11px] mb-1">
                        <span className="text-zinc-400">pass@1 ({c.passed}/{c.trials})</span>
                        <span className="text-zinc-100">{passPct}%</span>
                      </div>
                      <div className="h-2 rounded-full bg-zinc-900 overflow-hidden">
                        <div
                          className={`h-full ${passPct === 100 ? 'bg-emerald-400' : passPct >= 60 ? 'bg-amber-400' : 'bg-rose-500'}`}
                          style={{ width: `${passPct}%` }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="flex justify-between text-[11px] mb-1">
                        <span className="text-zinc-400">pass^{c.k} consistency</span>
                        <span className="text-sky-300">{powKPct}%</span>
                      </div>
                      <div className="h-2 rounded-full bg-zinc-900 overflow-hidden">
                        <div className="h-full bg-sky-400" style={{ width: `${powKPct}%` }} />
                      </div>
                    </div>
                  </div>

                  {/* Tail Risk & Perf Grid */}
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                    <div className="rounded-lg bg-zinc-950 border border-zinc-800/80 p-2">
                      <div className="text-zinc-500">fail@1,000</div>
                      <div className={c.expectedFailuresPer1000 === 0 ? 'text-emerald-300 font-bold' : 'text-rose-300 font-bold'}>
                        {c.expectedFailuresPer1000} / 1k
                      </div>
                      <div className="text-[10px] text-zinc-500">
                        95% CI {(c.failRateCiLow * 100).toFixed(0)}–{(c.failRateCiHigh * 100).toFixed(0)}%
                      </div>
                    </div>
                    <div className="rounded-lg bg-zinc-950 border border-zinc-800/80 p-2">
                      <div className="text-zinc-500">Latency (P95)</div>
                      <div className="text-zinc-100 font-bold">{c.p95LatencyMs} ms</div>
                      <div className="text-[10px] text-zinc-500">
                        {c.estimatedCostPerSuccessUsd !== null
                          ? `$${c.estimatedCostPerSuccessUsd.toFixed(4)} / pass`
                          : `avg ${c.meanLatencyMs}ms`}
                      </div>
                    </div>
                  </div>

                  {/* Dominant State Diff Footprint */}
                  <div className="pt-1 border-t border-zinc-800/70 space-y-1">
                    <div className="text-[10px] font-mono uppercase text-zinc-500">
                      Dominant SQLite State Diff ({c.dominantStateDiffHash})
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {diffEntries.length === 0 ? (
                        <span className="text-[11px] font-mono text-zinc-500">No table mutations</span>
                      ) : (
                        diffEntries.map(([tbl, d]) => (
                          <span
                            key={tbl}
                            className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 font-mono text-[10px] text-zinc-300"
                          >
                            {tbl}: +{d.added}/~{d.modified}/-{d.removed}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Pairwise Counterfactual Divergence Matrix */}
          {selected.pairwise.length > 0 && (
            <div className="rounded-xl border border-zinc-800 bg-[#0d111a] overflow-hidden">
              <div className="px-4 py-2.5 border-b border-zinc-800 bg-zinc-900/40 text-xs font-semibold">
                Pairwise Counterfactual Divergence (Identical Paired Chaos Seeds)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="text-[10px] uppercase text-zinc-400 border-b border-zinc-800/80">
                    <tr>
                      <th className="px-4 py-2">Pair</th>
                      <th className="px-4 py-2">Outcome Agreement</th>
                      <th className="px-4 py-2">State-Diff Divergence</th>
                      <th className="px-4 py-2">Pass Rate Δ (A − B)</th>
                      <th className="px-4 py-2">Latency Δ</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {selected.pairwise.map((p) => (
                      <tr key={`${p.candidateA}-${p.candidateB}`} className="text-zinc-200">
                        <td className="px-4 py-2.5 font-semibold">
                          {p.candidateA} <span className="text-zinc-500">vs</span> {p.candidateB}
                        </td>
                        <td className="px-4 py-2.5">{(p.outcomeAgreementRate * 100).toFixed(1)}%</td>
                        <td className="px-4 py-2.5 text-amber-300">{(p.stateDiffDivergenceRate * 100).toFixed(1)}%</td>
                        <td className={`px-4 py-2.5 ${p.passRateDelta >= 0 ? 'text-emerald-300' : 'text-rose-300'}`}>
                          {p.passRateDelta >= 0 ? '+' : ''}
                          {(p.passRateDelta * 100).toFixed(1)}%
                        </td>
                        <td className="px-4 py-2.5 text-zinc-400">
                          {p.latencyDeltaMs >= 0 ? '+' : ''}
                          {p.latencyDeltaMs}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
