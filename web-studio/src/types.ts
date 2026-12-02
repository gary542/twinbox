export interface HealthResponse {
  ok: boolean;
  runtime: 'node' | 'go' | string;
  version: string;
  edition: 'ts-node' | 'go-binary' | string;
  sandboxId?: string;
}

export interface SnapshotInfo {
  label: string;
  createdAt?: string;
  sandboxId?: string;
}

export interface SandboxInfo {
  id: string;
  name: string;
  createdAt?: string;
}

export interface SandboxesResponse {
  active: string;
  sandboxes: SandboxInfo[];
  snapshots: SnapshotInfo[];
}

export interface SandboxStateResponse {
  sandboxId?: string;
  tables: Record<string, Record<string, unknown>[]>;
}

export interface TableDiff {
  added: Record<string, unknown>[];
  modified: Array<{
    before?: Record<string, unknown>;
    after?: Record<string, unknown>;
    [key: string]: unknown;
  }>;
  removed: Record<string, unknown>[];
}

export interface SandboxDiffResponse {
  from: string;
  tables: Record<string, TableDiff>;
}

export interface TwinItem {
  id: string;
  name: string;
  prefix?: string;
  description?: string;
  category?: string;
  format?: string;
  routes?: Array<string | { method?: string; path?: string; operation?: string }>;
  tools?: Array<string | { name?: string; description?: string }>;
  tier?: 'oss' | 'cloud' | string;
  status?: string;
}

export interface TwinsResponse {
  builtin: TwinItem[];
  compiled: TwinItem[];
  enterpriseCatalog: TwinItem[];
}

export interface CompileTwinRequest {
  name: string;
  format: 'openapi' | 'mcp';
  spec: string;
}

export interface CompileTwinResponse {
  ok?: boolean;
  twin?: TwinItem;
  name?: string;
  prefix?: string;
  routes?: Array<string | { method?: string; path?: string; operation?: string }>;
  tools?: Array<string | { name?: string; description?: string }>;
  manifest?: Record<string, unknown>;
  error?: string;
}

export type ChaosRuleType =
  | 'rate_limit_once'
  | 'rate_limit'
  | 'outage'
  | 'http_error'
  | 'latency'
  | 'prompt_injection'
  | string;

export interface ChaosRule {
  id: string;
  name?: string;
  enabled: boolean;
  type: ChaosRuleType;
  target: string;
  statusCode?: number;
  latencyMs?: number;
  payload?: string;
  probability?: number;
  once?: boolean;
  triggers?: number;
}

export interface ChaosConfig {
  seed: number | string;
  rules: ChaosRule[];
}

export interface PolicyBudgetStatus {
  ruleId: string;
  toolOrRoute: string;
  field: string;
  used: number;
  maxTotal: number;
  remaining: number;
  windowSeconds: number;
  callCount: number;
  percentUsed: number;
  action: string;
}

export interface PolicyRule {
  id: string;
  name?: string;
  effect?: 'allow' | 'deny' | 'require_approval' | string;
  action?: 'allow' | 'deny' | 'require_approval' | string;
  match?: string | Record<string, unknown>;
  toolOrRoute?: string;
  condition?: string | Record<string, unknown>;
  budget?: {
    field?: string;
    max_total: number;
    window_seconds?: number;
  };
  message?: string;
}

export interface PoliciesResponse {
  yaml: string;
  rules: PolicyRule[];
  budgets?: PolicyBudgetStatus[];
}

export interface PolicyEvalRequest {
  toolOrRoute: string;
  args?: Record<string, unknown>;
  payload?: unknown;
  commit?: boolean;
}

export interface PolicyEvalResponse {
  decision: 'allow' | 'deny' | 'require_approval' | string;
  ruleId?: string;
  message?: string;
  matchedRule?: unknown;
  approvalId?: string;
  budget?: {
    ruleId: string;
    field: string;
    used: number;
    projected: number;
    maxTotal: number;
    remaining: number;
    windowSeconds: number;
  };
  budgets?: PolicyBudgetStatus[];
  raw?: unknown;
}

export interface ApprovalItem {
  id: string;
  status: 'pending' | 'approved' | 'denied' | string;
  toolOrRoute: string;
  ruleId?: string;
  message?: string;
  args?: unknown;
  payload?: unknown;
  createdAt?: string;
  resolvedAt?: string;
}

export interface TraceEntry {
  seq: number;
  runId?: string;
  timestampMs: number;
  protocol: 'HTTP' | 'MCP' | string;
  twin: string;
  method: string;
  operation: string;
  request: unknown;
  response: unknown;
  statusCode: number;
  latencyMs: number;
  chaosApplied?: string | null;
  policyDecision?: 'allow' | 'deny' | 'require_approval' | string | null;
  policyRuleId?: string | null;
  policyMessage?: string | null;
}

export interface RunEntry {
  id: string;
  scenarioName: string;
  status: string;
  startedAt?: string;
  finishedAt?: string;
  summary?: Record<string, unknown>;
}

export interface CloudStatusResponse {
  authenticated: boolean;
  user?: {
    email?: string;
    name?: string;
    org?: string;
    plan?: string;
  };
  endpoint?: string;
  plan?: string;
  mode?: string;
}

export interface CloudShareResponse {
  ok?: boolean;
  requiresLogin?: boolean;
  url?: string;
  shareUrl?: string;
  permalink?: string;
  id?: string;
  runId?: string;
  message?: string;
}

export type ActiveTab =
  | 'traces'
  | 'state'
  | 'chaos'
  | 'policy'
  | 'arena'
  | 'compiler'
  | 'catalog';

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
}

export interface ArenaPairwiseComparison {
  candidateA: string;
  candidateB: string;
  pairedTrials: number;
  outcomeAgreementRate: number;
  stateDiffDivergenceRate: number;
  passRateDelta: number;
  latencyDeltaMs: number;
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

export interface ToastMessage {
  id: string;
  kind: 'success' | 'error' | 'info' | 'warning';
  title: string;
  detail?: string;
}
