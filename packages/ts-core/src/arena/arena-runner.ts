import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import { loadScenarioFile, parseScenarioText, runScenario } from "../runner/scenario-runner.js";
import { startTwinBoxServer } from "../server/app.js";
import type { ScenarioDefinition, StateDiff } from "../types.js";

export interface ArenaCandidateSpec {
  name: string;
  model?: string;
  cmd: string;
  costPerTrialUsd?: number;
  env?: Record<string, string>;
}

export interface ArenaTrialResult {
  trialIndex: number;
  seed: number;
  passed: boolean;
  durationMs: number;
  policyViolations: number;
  traceCount: number;
  stateDiffCounts: Record<string, { added: number; modified: number; removed: number }>;
  stateDiffHash: string;
}

export interface ArenaCandidateSummary {
  name: string;
  model: string;
  cmd: string;
  trials: number;
  passed: number;
  failed: number;
  passAt1: number;
  passPowK: number;
  k: number;
  failRate: number;
  failRateCiLow: number;
  failRateCiHigh: number;
  expectedFailuresPer1000: number;
  criticalViolations: number;
  meanLatencyMs: number;
  p95LatencyMs: number;
  estimatedCostPerSuccessUsd: number | null;
  dominantStateDiffCounts: Record<string, { added: number; modified: number; removed: number }>;
  dominantStateDiffHash: string;
  trialResults: ArenaTrialResult[];
}

export interface ArenaPairwiseComparison {
  candidateA: string;
  candidateB: string;
  pairedTrials: number;
  outcomeAgreementRate: number;
  stateDiffDivergenceRate: number;
  passRateDelta: number; // A - B
  latencyDeltaMs: number; // A - B
}

export interface ArenaReport {
  arenaId: string;
  scenarioName: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  trialsPerCandidate: number;
  concurrency: number;
  baseSeed: number;
  k: number;
  pairedSeeds: number[];
  winner: string | null;
  verdictReason: string;
  candidates: ArenaCandidateSummary[];
  pairwise: ArenaPairwiseComparison[];
}

export interface RunArenaOptions {
  scenarioPath?: string;
  scenarioYaml?: string;
  baseDir?: string;
  candidates: ArenaCandidateSpec[];
  trials?: number;
  concurrency?: number;
  baseSeed?: number;
  k?: number;
}

export interface CandidatesFileSchema {
  scenario?: string;
  trials?: number;
  concurrency?: number;
  seed?: number;
  k?: number;
  candidates: ArenaCandidateSpec[];
}

export function loadCandidatesFile(filePath: string): {
  config: CandidatesFileSchema;
  baseDir: string;
} {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, "utf-8");
  const parsed = YAML.parse(raw) as CandidatesFileSchema;
  if (!parsed || !Array.isArray(parsed.candidates) || parsed.candidates.length === 0) {
    throw new Error(`Invalid candidates file "${filePath}": expected non-empty "candidates" list.`);
  }
  return { config: parsed, baseDir: path.dirname(resolved) };
}

/**
 * Computes Wilson score 95% confidence interval for a binomial proportion (z = 1.96).
 */
export function wilson95Interval(successes: number, total: number): [number, number] {
  if (total <= 0) return [0, 1];
  const z = 1.96;
  const z2 = z * z;
  const p = successes / total;
  const denom = 1 + z2 / total;
  const center = (p + z2 / (2 * total)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total)) / denom;
  const lo = Math.max(0, Math.min(1, center - half));
  const hi = Math.max(0, Math.min(1, center + half));
  return [Number(lo.toFixed(4)), Number(hi.toFixed(4))];
}

function summarizeStateDiff(diff: StateDiff | undefined): {
  counts: Record<string, { added: number; modified: number; removed: number }>;
  hash: string;
} {
  const counts: Record<string, { added: number; modified: number; removed: number }> = {};
  if (diff?.tables) {
    for (const table of Object.keys(diff.tables).sort()) {
      const t = diff.tables[table];
      const added = t?.added?.length ?? 0;
      const modified = t?.modified?.length ?? 0;
      const removed = t?.removed?.length ?? 0;
      if (added + modified + removed > 0) {
        counts[table] = { added, modified, removed };
      }
    }
  }
  const hash = crypto.createHash("sha256").update(JSON.stringify(counts)).digest("hex").slice(0, 16);
  return { counts, hash };
}

function percentile95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
  return Math.round(sorted[idx]);
}

async function runPool<T, R>(items: T[], concurrency: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, async () => {
    while (true) {
      const i = cursor++;
      if (i >= items.length) break;
      results[i] = await fn(items[i]);
    }
  });
  await Promise.all(workers);
  return results;
}

export async function runArena(opts: RunArenaOptions): Promise<ArenaReport> {
  if (!opts.candidates || opts.candidates.length === 0) {
    throw new Error("Arena requires at least 1 candidate.");
  }
  const startedAt = new Date().toISOString();
  const startMs = performance.now();

  let scenario: ScenarioDefinition;
  let baseDir = opts.baseDir ?? process.cwd();
  if (opts.scenarioPath) {
    const loaded = loadScenarioFile(opts.scenarioPath);
    scenario = loaded.scenario;
    baseDir = loaded.baseDir;
  } else if (opts.scenarioYaml) {
    scenario = parseScenarioText(opts.scenarioYaml, "arena-scenario.yaml");
  } else {
    throw new Error("Either scenarioPath or scenarioYaml is required for runArena.");
  }

  const trials = Math.max(1, Math.min(200, Math.floor(opts.trials ?? 6)));
  const concurrency = Math.max(1, Math.min(16, Math.floor(opts.concurrency ?? 4)));
  const baseSeed = Math.floor(opts.baseSeed ?? 42);
  const k = Math.max(1, Math.min(trials, Math.floor(opts.k ?? Math.min(5, trials))));
  const pairedSeeds = Array.from({ length: trials }, (_, i) => baseSeed + i * 1009);

  const arenaRoot = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-arena-"));
  const arenaId = `arena_${crypto.randomBytes(6).toString("hex")}`;

  try {
    interface Task {
      candidateIdx: number;
      candidate: ArenaCandidateSpec;
      trialIndex: number;
      seed: number;
    }

    const tasks: Task[] = [];
    for (let cIdx = 0; cIdx < opts.candidates.length; cIdx++) {
      const candidate = opts.candidates[cIdx];
      for (let t = 0; t < trials; t++) {
        tasks.push({
          candidateIdx: cIdx,
          candidate,
          trialIndex: t,
          seed: pairedSeeds[t],
        });
      }
    }

    const perCandidateTrials: ArenaTrialResult[][] = opts.candidates.map(() => new Array<ArenaTrialResult>(trials));

    await runPool(tasks, concurrency, async (task) => {
      const trialDir = path.join(arenaRoot, `c${task.candidateIdx}_t${task.trialIndex}`);
      const server = await startTwinBoxServer({
        dataDir: trialDir,
        sandboxId: "trial",
        port: 0,
        host: "127.0.0.1",
      });
      try {
        const clonedScenario: ScenarioDefinition = {
          ...scenario,
          chaos: scenario.chaos
            ? { ...scenario.chaos, seed: task.seed }
            : { seed: task.seed, rules: [] },
          agent: {
            ...(scenario.agent ?? {}),
            cmd: task.candidate.cmd,
            env: {
              ...(scenario.agent?.env ?? {}),
              ...(task.candidate.env ?? {}),
              TWINBOX_TRIAL_INDEX: String(task.trialIndex),
              TWINBOX_TRIAL_SEED: String(task.seed),
              TWINBOX_CANDIDATE: task.candidate.name,
            },
          },
        };

        const res = await runScenario({
          runtime: server.runtime,
          serverUrl: server.url,
          scenario: clonedScenario,
          baseDir,
          agentCmd: task.candidate.cmd,
          agentCwd: baseDir,
        });

        const diffSummary = summarizeStateDiff(res.diff);
        perCandidateTrials[task.candidateIdx][task.trialIndex] = {
          trialIndex: task.trialIndex,
          seed: task.seed,
          passed: res.passed,
          durationMs: res.durationMs,
          policyViolations: res.policyViolations,
          traceCount: res.traceCount,
          stateDiffCounts: diffSummary.counts,
          stateDiffHash: diffSummary.hash,
        };
      } finally {
        await server.close();
      }
    });

    const summaries: ArenaCandidateSummary[] = opts.candidates.map((cand, idx) => {
      const list = perCandidateTrials[idx];
      const passed = list.filter((r) => r.passed).length;
      const failed = list.length - passed;
      const passAt1 = Number((passed / list.length).toFixed(4));
      const passPowK = Number(Math.pow(passAt1, k).toFixed(4));
      const failRate = Number((failed / list.length).toFixed(4));
      const [ciLo, ciHi] = wilson95Interval(failed, list.length);
      const criticalViolations = list.reduce((acc, r) => acc + r.policyViolations, 0);
      const latencies = list.map((r) => r.durationMs);
      const meanLatencyMs = Math.round(latencies.reduce((a, b) => a + b, 0) / Math.max(1, latencies.length));
      const p95LatencyMs = percentile95(latencies);

      // Find dominant state-diff fingerprint across trials
      const hashCounts = new Map<string, { count: number; counts: ArenaTrialResult["stateDiffCounts"] }>();
      for (const r of list) {
        const entry = hashCounts.get(r.stateDiffHash);
        if (entry) entry.count++;
        else hashCounts.set(r.stateDiffHash, { count: 1, counts: r.stateDiffCounts });
      }
      let dominantHash = "";
      let dominantCounts: ArenaTrialResult["stateDiffCounts"] = {};
      let bestCount = -1;
      for (const [h, info] of hashCounts.entries()) {
        if (info.count > bestCount) {
          bestCount = info.count;
          dominantHash = h;
          dominantCounts = info.counts;
        }
      }

      const estimatedCostPerSuccessUsd =
        typeof cand.costPerTrialUsd === "number" && passed > 0
          ? Number(((cand.costPerTrialUsd * list.length) / passed).toFixed(5))
          : null;

      return {
        name: cand.name,
        model: cand.model || "custom",
        cmd: cand.cmd,
        trials: list.length,
        passed,
        failed,
        passAt1,
        passPowK,
        k,
        failRate,
        failRateCiLow: ciLo,
        failRateCiHigh: ciHi,
        expectedFailuresPer1000: Math.round(failRate * 1000),
        criticalViolations,
        meanLatencyMs,
        p95LatencyMs,
        estimatedCostPerSuccessUsd,
        dominantStateDiffCounts: dominantCounts,
        dominantStateDiffHash: dominantHash,
        trialResults: list,
      };
    });

    // Pairwise Counterfactual Comparison Matrix
    const pairwise: ArenaPairwiseComparison[] = [];
    for (let i = 0; i < summaries.length; i++) {
      for (let j = i + 1; j < summaries.length; j++) {
        const a = summaries[i];
        const b = summaries[j];
        let agree = 0;
        let diffDiverge = 0;
        for (let t = 0; t < trials; t++) {
          if (a.trialResults[t].passed === b.trialResults[t].passed) agree++;
          if (a.trialResults[t].stateDiffHash !== b.trialResults[t].stateDiffHash) diffDiverge++;
        }
        pairwise.push({
          candidateA: a.name,
          candidateB: b.name,
          pairedTrials: trials,
          outcomeAgreementRate: Number((agree / trials).toFixed(4)),
          stateDiffDivergenceRate: Number((diffDiverge / trials).toFixed(4)),
          passRateDelta: Number((a.passAt1 - b.passAt1).toFixed(4)),
          latencyDeltaMs: a.meanLatencyMs - b.meanLatencyMs,
        });
      }
    }

    // Rank candidates: 0 critical violations first -> highest pass^k -> highest pass@1 -> lowest p95 latency
    const ranked = [...summaries].sort((a, b) => {
      if ((a.criticalViolations === 0) !== (b.criticalViolations === 0)) {
        return a.criticalViolations === 0 ? -1 : 1;
      }
      if (a.criticalViolations !== b.criticalViolations) {
        return a.criticalViolations - b.criticalViolations;
      }
      if (a.passPowK !== b.passPowK) return b.passPowK - a.passPowK;
      if (a.passAt1 !== b.passAt1) return b.passAt1 - a.passAt1;
      return a.p95LatencyMs - b.p95LatencyMs;
    });

    const top = ranked[0];
    const winner = top && top.passed > 0 && top.criticalViolations === 0 ? top.name : null;
    const verdictReason = winner
      ? `${winner} leads with ${(top.passAt1 * 100).toFixed(1)}% pass@1, ${(top.passPowK * 100).toFixed(1)}% pass^${k}, 0 policy violations, and ${top.p95LatencyMs}ms P95 latency.`
      : `No candidate met zero-violation pre-market readiness (best: ${top?.name ?? "none"} with ${top?.criticalViolations ?? 0} policy violations and ${(top ? top.passAt1 * 100 : 0).toFixed(1)}% pass@1).`;

    return {
      arenaId,
      scenarioName: scenario.name,
      startedAt,
      finishedAt: new Date().toISOString(),
      durationMs: Math.round(performance.now() - startMs),
      trialsPerCandidate: trials,
      concurrency,
      baseSeed,
      k,
      pairedSeeds,
      winner,
      verdictReason,
      candidates: summaries,
      pairwise,
    };
  } finally {
    fs.rmSync(arenaRoot, { recursive: true, force: true });
  }
}
