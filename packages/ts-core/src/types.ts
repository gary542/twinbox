export interface SandboxConfig {
  dataDir: string;
  sandboxId: string;
}

export interface GithubRepoRow {
  id: number;
  owner: string;
  name: string;
  full_name: string;
  description: string;
  default_branch: string;
  private: number;
  created_at: string;
}

export interface GithubIssueRow {
  id: number;
  owner: string;
  repo: string;
  number: number;
  title: string;
  body: string;
  state: string;
  labels_json: string;
  author: string;
  created_at: string;
  updated_at: string;
}

export interface GithubCommentRow {
  id: number;
  owner: string;
  repo: string;
  issue_number: number;
  body: string;
  author: string;
  created_at: string;
}

export interface GithubPullRow {
  id: number;
  owner: string;
  repo: string;
  number: number;
  title: string;
  body: string;
  head: string;
  base: string;
  state: string;
  merged: number;
  merged_at: string | null;
  author: string;
  created_at: string;
  updated_at: string;
}

export interface SlackChannelRow {
  id: string;
  name: string;
  topic: string;
  is_private: number;
  created_at: string;
}

export interface SlackMessageRow {
  id: number;
  channel_id: string;
  ts: string;
  user_id: string;
  text: string;
  thread_ts: string | null;
  created_at: string;
}

export interface StripeCustomerRow {
  id: string;
  email: string;
  name: string;
  metadata_json: string;
  created_at: string;
}

export interface StripeChargeRow {
  id: string;
  customer_id: string;
  amount: number;
  amount_refunded: number;
  currency: string;
  status: string;
  description: string;
  metadata_json: string;
  created_at: string;
}

export interface StripeRefundRow {
  id: string;
  charge_id: string;
  amount: number;
  currency: string;
  reason: string;
  status: string;
  metadata_json: string;
  created_at: string;
}

export interface LinearIssueRow {
  id: string;
  identifier: string;
  team_key: string;
  title: string;
  description: string;
  state: string;
  priority: number;
  assignee: string;
  labels_json: string;
  created_at: string;
  updated_at: string;
}

export interface CustomRecordRow {
  twin: string;
  entity: string;
  id: string;
  data_json: string;
  created_at: string;
  updated_at: string;
}

export interface TraceRow {
  seq?: number;
  run_id: string;
  timestamp_ms: number;
  protocol: "rest" | "mcp" | "graphql";
  twin: string;
  method: string;
  operation: string;
  request_json: string;
  response_json: string;
  status_code: number;
  latency_ms: number;
  chaos_applied: string;
  policy_decision: string;
  policy_rule_id: string;
  policy_message: string;
  prev_hash?: string;
  entry_hash?: string;
  agent_id?: string;
  agent_role?: string;
  delegator_id?: string;
  delegator_role?: string;
  workflow_id?: string;
}

export interface RetentionCheckpoint {
  id: number;
  purged_through_seq: number;
  last_purged_hash: string;
  next_seq: number;
  purged_count: number;
  created_at_ms: number;
  sig_hmac: string;
}

export interface TraceChainVerification {
  valid: boolean;
  total: number;
  tipHash: string;
  checkpoint?: RetentionCheckpoint;
  brokenAtSeq?: number;
  reason?: string;
}

export type ExecutionClaimAction = "execute" | "replay" | "conflict" | "in_flight" | "uncertain";

export interface ExecutionClaimResult {
  action: ExecutionClaimAction;
  responseJson?: string;
  reason?: string;
}

export interface ApprovalSummary {
  action: string;
  recipient?: string;
  destination?: string;
  amount?: number;
  currency?: string;
  consequence: string;
  principal: string;
  workflowId: string;
}

export interface RunRow {
  id: string;
  scenario_name: string;
  status: "running" | "passed" | "failed" | "error";
  started_at: string;
  finished_at: string | null;
  summary_json: string;
}

export interface SnapshotInfo {
  label: string;
  createdAt: string;
  sizeBytes: number;
}

export const DOMAIN_TABLES = [
  "github_repos",
  "github_issues",
  "github_comments",
  "github_pulls",
  "slack_channels",
  "slack_messages",
  "stripe_customers",
  "stripe_charges",
  "stripe_refunds",
  "linear_issues",
  "custom_records",
] as const;

export type DomainTableName = (typeof DOMAIN_TABLES)[number];

export interface TableDiff {
  added: Record<string, unknown>[];
  modified: Array<{
    before: Record<string, unknown>;
    after: Record<string, unknown>;
  }>;
  removed: Record<string, unknown>[];
}

export interface StateDiff {
  sandboxId: string;
  from: string;
  tables: Record<string, TableDiff>;
}

export type ChaosMode =
  | "always"
  | "once"
  | "rate_limit_once"
  | "every_nth"
  | "probability";

export type ChaosFaultType =
  | "status"
  | "delay_ms"
  | "malformed_json"
  | "prompt_injection";

export interface ChaosRule {
  id: string;
  enabled?: boolean;
  target?: string;
  tool_or_route?: string;
  match?: string;
  twin?: string;
  method?: string;
  path?: string;
  mode?: ChaosMode;
  n?: number;
  probability?: number;
  fault?: ChaosFaultType;
  status?: number;
  retry_after_ms?: number;
  delay_ms?: number;
  message?: string;
  body?: unknown;
  payload?: string;
  field?: string;
}

export interface ChaosConfig {
  seed: number;
  rules: ChaosRule[];
}

export type PolicyAction = "allow" | "deny" | "require_approval" | "warn";
export type PolicySeverity = "info" | "warning" | "critical";
export type PolicyProfile = "dev" | "production";

export interface PolicyBudgetConfig {
  field?: string;
  max_total: number;
  window_seconds?: number;
  scope?: "global" | "workflow" | "agent";
  /** When true, guard proxy rolls back reserved budget if the upstream MCP call fails (5xx / transport error). */
  release_on_upstream_error?: boolean;
}

export interface BudgetCheckItem {
  ruleId: string;
  ledgerKey: string;
  delta: number;
  maxTotal: number;
  windowSeconds: number;
}

export interface BudgetReserveResult {
  allowed: boolean;
  /** True if requestId was already recorded (idempotent retry — not double-charged). */
  deduplicated: boolean;
  exceeded?: {
    ruleId: string;
    ledgerKey: string;
    used: number;
    projected: number;
    maxTotal: number;
    remaining: number;
    windowSeconds: number;
  };
}

export interface DurableBudgetStore {
  getBudgetUsage(ledgerKey: string, windowSeconds: number, nowMs: number): { used: number; callCount: number };
  tryReserveBudgets(items: BudgetCheckItem[], nowMs: number, requestId?: string, dryRun?: boolean): BudgetReserveResult;
  rollbackBudgetRequest(requestId: string): number;
  markBudgetUncertain?(requestId: string): number;
  resetBudgets(): void;
}

export interface PolicyEngineOptions {
  profile?: PolicyProfile;
  budgetStore?: DurableBudgetStore;
}

export interface PolicyBudgetStatus {
  ruleId: string;
  toolOrRoute: string;
  field: string;
  scope?: string;
  used: number;
  maxTotal: number;
  remaining: number;
  windowSeconds: number;
  callCount: number;
  percentUsed: number;
  action: PolicyAction;
}

export interface PolicyRule {
  id: string;
  description?: string;
  enabled?: boolean;
  tool_or_route: string;
  action: PolicyAction;
  severity?: PolicySeverity;
  when?: string;
  payload_regex?: string;
  agent_role?: string;
  delegated_by_role?: string;
  max_delegation_depth?: number;
  detect_covert_channel?: boolean;
  budget?: PolicyBudgetConfig;
  message?: string;
}

export interface PolicyConfig {
  version?: string;
  name?: string;
  description?: string;
  default_action?: PolicyAction;
  yaml?: string;
  rules: PolicyRule[];
  budgets?: PolicyBudgetStatus[];
}

export interface SwarmContext {
  agentId?: string;
  agentRole?: string;
  delegatorId?: string;
  delegatorRole?: string;
  delegationDepth?: number;
  workflowId?: string;
}

export interface PolicyEvalInput {
  tool?: string;
  route?: string;
  toolOrRoute?: string;
  method?: string;
  twin?: string;
  args?: Record<string, unknown>;
  payload?: unknown;
  dryRun?: boolean;
  nowMs?: number;
  /** Optional idempotency / request key so retries are not double-charged against durable budgets. */
  requestId?: string;
  /** When true, indicates human approval was already granted; re-evaluates deny + budget rules cleanly. */
  approved?: boolean;
  agentId?: string;
  agentRole?: string;
  delegatorId?: string;
  delegatorRole?: string;
  delegationDepth?: number;
  workflowId?: string;
}

export interface PolicyEvalResult {
  decision: PolicyAction;
  allowed: boolean;
  ruleId: string;
  severity: PolicySeverity;
  message: string;
  /** Canonical principal+operation+delta scoped request key used for durable budget rollback/reconciliation. */
  budgetRequestKey?: string;
  budget?: {
    ruleId: string;
    field: string;
    used: number;
    projected: number;
    maxTotal: number;
    remaining: number;
    windowSeconds: number;
  };
  matchedRules: Array<{
    id: string;
    action: PolicyAction;
    severity: PolicySeverity;
    message: string;
  }>;
}

export interface ApprovalRequest {
  id: string;
  sandboxId: string;
  tool: string;
  route?: string;
  twin: string;
  args: Record<string, unknown>;
  /** Action-specific human-readable decision summary without exposing raw secrets (TB-11). */
  summary?: ApprovalSummary;
  /** Canonical SHA-256 digest of { tool, args } binding approval to exact payload (TB-11). */
  requestDigest?: string;
  /** Authenticated principal (agentId) bound to this approval (TB-11). */
  principal?: string;
  /** SHA-256 of active policy.yaml at approval creation time (TB-11). */
  policySha256?: string;
  /** Finite expiry timestamp for this approval request (TB-11). */
  expiresAt?: string;
  /** Authenticated operator/approver who resolved this approval (TB-11). */
  approvedBy?: string;
  ruleId: string;
  message: string;
  status: "pending" | "approved" | "denied" | "timeout";
  createdAt: string;
  resolvedAt?: string;
  reason?: string;
}

export type CompiledAction = "list" | "get" | "create" | "update" | "delete";

export interface CompiledEntity {
  name: string;
  idField: string;
  fields?: Record<string, unknown>;
}

export interface CompiledRoute {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  entity: string;
  action: CompiledAction;
  operationId: string;
  summary?: string;
  idParam?: string;
}

export interface CompiledMcpTool {
  name: string;
  description: string;
  entity: string;
  action: CompiledAction;
  inputSchema: Record<string, unknown>;
}

export interface CompiledTwinManifest {
  name: string;
  title?: string;
  version: string;
  sourceFormat: "openapi" | "mcp";
  createdAt: string;
  entities: CompiledEntity[];
  routes: CompiledRoute[];
  mcpTools: CompiledMcpTool[];
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface CustomSeedRecord {
  twin: string;
  entity: string;
  id?: string;
  data: Record<string, unknown>;
}

export interface TwinSeedPayload {
  github?: {
    repos?: Array<Record<string, unknown>>;
    issues?: Array<Record<string, unknown>>;
    comments?: Array<Record<string, unknown>>;
    pulls?: Array<Record<string, unknown>>;
  };
  slack?: {
    channels?: Array<Record<string, unknown>>;
    messages?: Array<Record<string, unknown>>;
  };
  stripe?: {
    customers?: Array<Record<string, unknown>>;
    charges?: Array<Record<string, unknown>>;
    refunds?: Array<Record<string, unknown>>;
  };
  linear?: {
    issues?: Array<Record<string, unknown>>;
  };
  custom?:
    | CustomSeedRecord[]
    | Record<string, Record<string, Array<Record<string, unknown>>>>;
}

export interface ScenarioStep {
  name?: string;
  protocol: "rest" | "mcp";
  method?: string;
  path?: string;
  tool?: string;
  arguments?: Record<string, unknown>;
  body?: unknown;
  retry_on_status?: number[];
}

export interface ScenarioAssertion {
  id?: string;
  name?: string;
  description?: string;
  type: "state_equals" | "policy_zero_violations" | "trace_contains" | "trace_count";
  table?: string;
  where?: Record<string, unknown>;
  count?: number;
  min_count?: number;
  max_count?: number;
  field?: string;
  equals?: unknown;
  expected?: unknown;
  twin?: string;
  operation?: string;
  method?: string;
  status_code?: number;
  chaos_applied?: string;
  policy_decision?: "allow" | "deny" | "require_approval" | "warn";
}

export interface ScenarioDefinition {
  version?: string;
  name: string;
  description?: string;
  sandbox?: string;
  seed?: TwinSeedPayload;
  twins?: Array<{
    name: string;
    format?: "openapi" | "mcp";
    spec: string;
  }>;
  chaos?: ChaosConfig;
  policy?: string | PolicyConfig;
  agent?: {
    cmd?: string;
    timeout_ms?: number;
    env?: Record<string, string>;
  };
  steps?: ScenarioStep[];
  assertions?: ScenarioAssertion[];
}

export interface AssertionResult {
  id: string;
  description: string;
  type: string;
  passed: boolean;
  message: string;
  expected?: unknown;
  actual?: unknown;
}

export interface ScenarioRunResult {
  runId: string;
  scenarioName: string;
  passed: boolean;
  status: "passed" | "failed" | "error";
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  agentExitCode: number | null;
  agentStdout: string;
  agentStderr: string;
  assertions: AssertionResult[];
  traceCount: number;
  policyViolations: number;
  diff?: StateDiff;
}

export interface CloudSession {
  authenticated: boolean;
  mode: "local" | "demo-preview" | "cloud";
  user?: {
    email: string;
    name: string;
    plan: "community" | "pro-preview" | "enterprise";
  };
  token?: string;
  cloudUrl: string;
  loggedInAt?: string;
}

export interface TwinBoxEvent {
  type:
    | "connected"
    | "trace"
    | "chaos"
    | "policy"
    | "snapshot"
    | "reset"
    | "approval"
    | "run"
    | "twin";
  timestamp: string;
  sandboxId?: string;
  data: unknown;
}
