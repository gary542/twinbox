import type {
  ApprovalItem,
  ChaosConfig,
  ChaosRule,
  CloudShareResponse,
  CloudStatusResponse,
  CompileTwinRequest,
  CompileTwinResponse,
  HealthResponse,
  PoliciesResponse,
  PolicyEvalRequest,
  PolicyEvalResponse,
  RunEntry,
  SandboxDiffResponse,
  SandboxesResponse,
  SandboxStateResponse,
  TableDiff,
  TraceEntry,
  TwinItem,
  TwinsResponse,
} from '../types';

const API_BASE = '/api/v1';

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const url = path.startsWith('http') ? path : `${API_BASE}${path}`;
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (init?.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(url, { ...init, headers });
  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }

  if (!res.ok) {
    const errObj = parsed as Record<string, unknown> | null;
    const msg =
      (errObj && typeof errObj.error === 'string' && errObj.error) ||
      (errObj && typeof errObj.message === 'string' && errObj.message) ||
      `HTTP ${res.status} ${res.statusText}`;
    const err = new Error(msg) as Error & { status?: number; body?: unknown };
    err.status = res.status;
    err.body = parsed;
    throw err;
  }

  return parsed as T;
}

function tryParseJson(val: unknown): unknown {
  if (typeof val !== 'string') return val;
  const trimmed = val.trim();
  if (!trimmed) return null;
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return val;
    }
  }
  return val;
}

export function normalizeTrace(raw: Record<string, unknown>, fallbackSeq = 0): TraceEntry {
  const seq = Number(raw.seq ?? raw.id ?? fallbackSeq);
  const tsRaw = raw.timestamp_ms ?? raw.timestampMs ?? raw.timestamp ?? Date.now();
  const timestampMs =
    typeof tsRaw === 'number'
      ? tsRaw > 1e12
        ? tsRaw
        : tsRaw * 1000
      : typeof tsRaw === 'string'
        ? Date.parse(tsRaw) || Date.now()
        : Date.now();

  const chaosRaw = raw.chaos_applied ?? raw.chaosApplied ?? raw.chaos ?? null;
  let chaosApplied: string | null = null;
  if (typeof chaosRaw === 'string' && chaosRaw.trim()) {
    chaosApplied = chaosRaw;
  } else if (chaosRaw && typeof chaosRaw === 'object') {
    const c = chaosRaw as Record<string, unknown>;
    chaosApplied = String(c.type ?? c.name ?? c.ruleId ?? JSON.stringify(c));
  }

  const policyDecisionRaw =
    raw.policy_decision ?? raw.policyDecision ?? (raw.policy as Record<string, unknown> | undefined)?.decision ?? null;

  return {
    seq,
    runId: (raw.run_id ?? raw.runId) as string | undefined,
    timestampMs,
    protocol: String(raw.protocol ?? (String(raw.method ?? '').toUpperCase() === 'MCP' ? 'MCP' : 'HTTP')).toUpperCase(),
    twin: String(raw.twin ?? 'core'),
    method: String(raw.method ?? 'POST').toUpperCase(),
    operation: String(raw.operation ?? raw.path ?? raw.tool ?? raw.route ?? '/'),
    request: tryParseJson(raw.request_json ?? raw.requestJson ?? raw.request ?? null),
    response: tryParseJson(raw.response_json ?? raw.responseJson ?? raw.response ?? null),
    statusCode: Number(raw.status_code ?? raw.statusCode ?? 200),
    latencyMs: Number(raw.latency_ms ?? raw.latencyMs ?? 0),
    chaosApplied,
    policyDecision: policyDecisionRaw ? String(policyDecisionRaw).toLowerCase() : null,
    policyRuleId: (raw.policy_rule_id ?? raw.policyRuleId ?? null) as string | null,
    policyMessage: (raw.policy_message ?? raw.policyMessage ?? null) as string | null,
  };
}

function normalizeTwin(raw: unknown, defaultTier: 'oss' | 'cloud'): TwinItem {
  if (typeof raw === 'string') {
    return {
      id: raw.toLowerCase().replace(/[^a-z0-9_-]+/g, '-'),
      name: raw,
      prefix: `/twins/${raw.toLowerCase()}`,
      tier: defaultTier,
    };
  }
  const obj = (raw ?? {}) as Record<string, unknown>;
  const id = String(obj.id ?? obj.name ?? obj.slug ?? 'twin');
  return {
    id,
    name: String(obj.name ?? obj.displayName ?? obj.id ?? 'Twin'),
    prefix: (obj.prefix ?? obj.basePath ?? (defaultTier === 'oss' ? `/twins/${id}` : undefined)) as string | undefined,
    description: (obj.description ?? obj.summary) as string | undefined,
    category: (obj.category ?? obj.domain) as string | undefined,
    format: obj.format as string | undefined,
    routes: Array.isArray(obj.routes) ? (obj.routes as TwinItem['routes']) : undefined,
    tools: Array.isArray(obj.tools) ? (obj.tools as TwinItem['tools']) : undefined,
    tier: String(obj.tier ?? obj.plan ?? defaultTier),
    status: obj.status as string | undefined,
  };
}

function normalizeChaosRule(raw: Record<string, unknown>, idx: number): ChaosRule {
  const fault = String(raw.fault ?? '').toLowerCase();
  const mode = String(raw.mode ?? '').toLowerCase();
  const statusVal = raw.status ?? raw.statusCode ?? raw.status_code;
  const delayVal = raw.delay_ms ?? raw.latencyMs ?? raw.latency_ms;

  let derivedType = raw.type ? String(raw.type) : '';
  if (!derivedType) {
    if (fault === 'prompt_injection') derivedType = 'prompt_injection';
    else if (fault === 'delay_ms') derivedType = 'latency';
    else if (mode === 'rate_limit_once' || Number(statusVal) === 429) derivedType = 'rate_limit_once';
    else if (Number(statusVal) === 503) derivedType = 'outage';
    else derivedType = 'http_error';
  }

  return {
    id: String(raw.id ?? `rule-${idx + 1}`),
    name: raw.name ? String(raw.name) : raw.message ? String(raw.message) : undefined,
    enabled: raw.enabled !== undefined ? Boolean(raw.enabled) : true,
    type: derivedType,
    target: String(raw.target ?? raw.match ?? raw.operation ?? raw.route ?? '*'),
    statusCode: statusVal !== undefined ? Number(statusVal) : undefined,
    latencyMs: delayVal !== undefined ? Number(delayVal) : undefined,
    payload: (raw.payload ?? raw.injection ?? raw.body ?? undefined) as string | undefined,
    probability: raw.probability !== undefined ? Number(raw.probability) : undefined,
    once: raw.once !== undefined ? Boolean(raw.once) : mode === 'once' || mode === 'rate_limit_once',
    triggers: raw.triggers !== undefined ? Number(raw.triggers) : undefined,
  };
}

export const api = {
  async getHealth(): Promise<HealthResponse> {
    const data = await requestJson<Record<string, unknown>>('/health');
    return {
      ok: Boolean(data.ok ?? true),
      runtime: String(data.runtime ?? 'node'),
      version: String(data.version ?? '0.1.0'),
      edition: String(data.edition ?? (data.runtime === 'go' ? 'go-binary' : 'ts-node')),
      sandboxId: (data.sandboxId ?? data.sandbox_id ?? 'default') as string,
    };
  },

  async getSandboxes(): Promise<SandboxesResponse> {
    const data = await requestJson<Record<string, unknown>>('/sandboxes');
    const rawSandboxes = Array.isArray(data.sandboxes) ? data.sandboxes : ['default'];
    const sandboxes = rawSandboxes.map((item) => {
      if (typeof item === 'string') return { id: item, name: item };
      const obj = item as Record<string, unknown>;
      const id = String(obj.id ?? obj.name ?? 'default');
      return {
        id,
        name: String(obj.name ?? id),
        createdAt: (obj.createdAt ?? obj.created_at) as string | undefined,
      };
    });

    const rawSnapshots = Array.isArray(data.snapshots) ? data.snapshots : [];
    const snapshots = rawSnapshots.map((item) => {
      if (typeof item === 'string') return { label: item };
      const obj = item as Record<string, unknown>;
      return {
        label: String(obj.label ?? obj.name ?? obj.id ?? 'baseline'),
        createdAt: (obj.createdAt ?? obj.created_at) as string | undefined,
        sandboxId: (obj.sandboxId ?? obj.sandbox_id) as string | undefined,
      };
    });

    return {
      active: String(data.active ?? sandboxes[0]?.id ?? 'default'),
      sandboxes,
      snapshots,
    };
  },

  async takeSnapshot(sandboxId: string, label: string): Promise<unknown> {
    return requestJson(`/sandboxes/${encodeURIComponent(sandboxId)}/snapshot`, {
      method: 'POST',
      body: JSON.stringify({ label }),
    });
  },

  async resetSandbox(sandboxId: string, label?: string): Promise<unknown> {
    return requestJson(`/sandboxes/${encodeURIComponent(sandboxId)}/reset`, {
      method: 'POST',
      body: JSON.stringify(label ? { label } : {}),
    });
  },

  async getSandboxState(sandboxId: string): Promise<SandboxStateResponse> {
    const data = await requestJson<Record<string, unknown>>(
      `/sandboxes/${encodeURIComponent(sandboxId)}/state`,
    );
    const tables = (data.tables ?? data) as Record<string, Record<string, unknown>[]>;
    const cleanTables: Record<string, Record<string, unknown>[]> = {};
    for (const [k, v] of Object.entries(tables)) {
      if (Array.isArray(v)) {
        cleanTables[k] = v;
      }
    }
    return {
      sandboxId: String(data.sandboxId ?? data.sandbox_id ?? sandboxId),
      tables: cleanTables,
    };
  },

  async getSandboxDiff(sandboxId: string, fromLabel: string): Promise<SandboxDiffResponse> {
    const data = await requestJson<Record<string, unknown>>(
      `/sandboxes/${encodeURIComponent(sandboxId)}/diff?from=${encodeURIComponent(fromLabel)}`,
    );
    const rawTables = (data.tables ?? data.diff ?? {}) as Record<string, Partial<TableDiff>>;
    const tables: Record<string, TableDiff> = {};
    for (const [tableName, d] of Object.entries(rawTables)) {
      if (d && typeof d === 'object') {
        tables[tableName] = {
          added: Array.isArray(d.added) ? d.added : [],
          modified: Array.isArray(d.modified) ? d.modified : [],
          removed: Array.isArray(d.removed) ? d.removed : [],
        };
      }
    }
    return {
      from: String(data.from ?? fromLabel),
      tables,
    };
  },

  async getTwins(): Promise<TwinsResponse> {
    const data = await requestJson<Record<string, unknown>>('/twins');
    return {
      builtin: Array.isArray(data.builtin) ? data.builtin.map((x) => normalizeTwin(x, 'oss')) : [],
      compiled: Array.isArray(data.compiled) ? data.compiled.map((x) => normalizeTwin(x, 'oss')) : [],
      enterpriseCatalog: Array.isArray(data.enterpriseCatalog ?? data.enterprise_catalog)
        ? ((data.enterpriseCatalog ?? data.enterprise_catalog) as unknown[]).map((x) =>
            normalizeTwin(x, 'cloud'),
          )
        : [],
    };
  },

  async compileTwin(req: CompileTwinRequest): Promise<CompileTwinResponse> {
    return requestJson<CompileTwinResponse>('/twins/compile', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  },

  async getChaos(): Promise<ChaosConfig> {
    const data = await requestJson<Record<string, unknown>>('/chaos');
    const rules = Array.isArray(data.rules)
      ? data.rules.map((r, i) => normalizeChaosRule((r ?? {}) as Record<string, unknown>, i))
      : [];
    return {
      seed: (data.seed as number | string | undefined) ?? 42,
      rules,
    };
  },

  async saveChaos(config: ChaosConfig): Promise<ChaosConfig> {
    const seedNum = Number(config.seed);
    const payload = {
      seed: Number.isNaN(seedNum) ? 42 : seedNum,
      rules: config.rules.map((r) => {
        const isPrompt = r.type === 'prompt_injection';
        const isLatency = r.type === 'latency';
        const isRateLimitOnce = r.type === 'rate_limit_once';
        return {
          id: r.id,
          name: r.name,
          enabled: r.enabled,
          target: r.target,
          mode: isRateLimitOnce ? 'rate_limit_once' : r.once ? 'once' : 'always',
          fault: isPrompt ? 'prompt_injection' : isLatency ? 'delay_ms' : 'status',
          status: !isPrompt && !isLatency ? (r.statusCode ?? (r.type === 'outage' ? 503 : 429)) : undefined,
          delay_ms: isLatency ? (r.latencyMs ?? 1200) : undefined,
          payload: isPrompt ? (r.payload ?? '') : undefined,
          message: r.name,
        };
      }),
    };
    const data = await requestJson<Record<string, unknown>>('/chaos', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
    const rules = Array.isArray(data.rules)
      ? data.rules.map((r, i) => normalizeChaosRule((r ?? {}) as Record<string, unknown>, i))
      : config.rules;
    return {
      seed: (data.seed as number | string | undefined) ?? config.seed,
      rules,
    };
  },

  async getPolicies(): Promise<PoliciesResponse> {
    const data = await requestJson<Record<string, unknown>>('/policies');
    return {
      yaml: String(data.yaml ?? data.raw ?? data.content ?? ''),
      rules: Array.isArray(data.rules)
        ? (data.rules as PoliciesResponse['rules'])
        : Array.isArray(data.policies)
          ? (data.policies as PoliciesResponse['rules'])
          : [],
      budgets: Array.isArray(data.budgets) ? (data.budgets as PoliciesResponse['budgets']) : [],
    };
  },

  async savePolicies(yaml: string): Promise<PoliciesResponse> {
    const data = await requestJson<Record<string, unknown>>('/policies', {
      method: 'PUT',
      body: JSON.stringify({ yaml }),
    });
    return {
      yaml: String(data.yaml ?? data.raw ?? yaml),
      rules: Array.isArray(data.rules) ? (data.rules as PoliciesResponse['rules']) : [],
      budgets: Array.isArray(data.budgets) ? (data.budgets as PoliciesResponse['budgets']) : [],
    };
  },

  async resetPolicyBudgets(): Promise<PoliciesResponse['budgets']> {
    const data = await requestJson<Record<string, unknown>>('/policies/budgets/reset', {
      method: 'POST',
    });
    return Array.isArray(data.budgets) ? (data.budgets as PoliciesResponse['budgets']) : [];
  },

  async evaluatePolicy(req: PolicyEvalRequest): Promise<PolicyEvalResponse> {
    const data = await requestJson<Record<string, unknown>>('/policies/evaluate', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return {
      decision: String(data.decision ?? data.effect ?? data.action ?? 'allow').toLowerCase(),
      ruleId: (data.ruleId ?? data.rule_id) as string | undefined,
      message: (data.message ?? data.reason) as string | undefined,
      matchedRule: data.matchedRule ?? data.matched_rule,
      approvalId: (data.approvalId ?? data.approval_id) as string | undefined,
      budget: data.budget as PolicyEvalResponse['budget'],
      budgets: Array.isArray(data.budgets) ? (data.budgets as PolicyEvalResponse['budgets']) : undefined,
      raw: data,
    };
  },

  async getApprovals(): Promise<ApprovalItem[]> {
    const data = await requestJson<unknown>('/approvals');
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray((data as Record<string, unknown>)?.approvals)
        ? ((data as Record<string, unknown>).approvals as unknown[])
        : [];
    return rawList.map((item, idx) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        id: String(obj.id ?? `apr-${idx + 1}`),
        status: String(obj.status ?? 'pending').toLowerCase(),
        toolOrRoute: String(obj.toolOrRoute ?? obj.tool_or_route ?? obj.operation ?? obj.tool ?? 'unknown'),
        ruleId: (obj.ruleId ?? obj.rule_id) as string | undefined,
        message: (obj.message ?? obj.reason) as string | undefined,
        args: tryParseJson(obj.args ?? obj.args_json),
        payload: tryParseJson(obj.payload ?? obj.payload_json),
        createdAt: (obj.createdAt ?? obj.created_at) as string | undefined,
        resolvedAt: (obj.resolvedAt ?? obj.resolved_at) as string | undefined,
      };
    });
  },

  async resolveApproval(id: string, decision: 'approve' | 'deny'): Promise<unknown> {
    return requestJson(`/approvals/${encodeURIComponent(id)}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ decision }),
    });
  },

  async getTraces(): Promise<TraceEntry[]> {
    const data = await requestJson<unknown>('/traces');
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray((data as Record<string, unknown>)?.traces)
        ? ((data as Record<string, unknown>).traces as unknown[])
        : [];
    return rawList.map((item, idx) => normalizeTrace((item ?? {}) as Record<string, unknown>, idx + 1));
  },

  async clearTraces(): Promise<void> {
    await requestJson('/traces', { method: 'DELETE' });
  },

  async getRuns(): Promise<RunEntry[]> {
    const data = await requestJson<unknown>('/runs');
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray((data as Record<string, unknown>)?.runs)
        ? ((data as Record<string, unknown>).runs as unknown[])
        : [];
    return rawList.map((item, idx) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        id: String(obj.id ?? `run-${idx + 1}`),
        scenarioName: String(obj.scenarioName ?? obj.scenario_name ?? obj.name ?? 'unnamed-run'),
        status: String(obj.status ?? 'completed'),
        startedAt: (obj.startedAt ?? obj.started_at) as string | undefined,
        finishedAt: (obj.finishedAt ?? obj.finished_at) as string | undefined,
        summary: tryParseJson(obj.summary ?? obj.summary_json) as Record<string, unknown> | undefined,
      };
    });
  },

  async executeRun(payload?: Record<string, unknown>): Promise<unknown> {
    return requestJson('/runs/execute', {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
    });
  },

  async getCloudStatus(): Promise<CloudStatusResponse> {
    const data = await requestJson<Record<string, unknown>>('/cloud/status');
    const userObj = (data.user ?? data.account) as Record<string, unknown> | undefined;
    return {
      authenticated: Boolean(data.authenticated ?? data.loggedIn ?? data.logged_in ?? false),
      user: userObj
        ? {
            email: userObj.email as string | undefined,
            name: userObj.name as string | undefined,
            org: (userObj.org ?? data.org) as string | undefined,
            plan: (userObj.plan ?? data.plan) as string | undefined,
          }
        : data.email
          ? {
              email: String(data.email),
              name: data.name as string | undefined,
              org: data.org as string | undefined,
              plan: data.plan as string | undefined,
            }
          : undefined,
      endpoint: data.endpoint as string | undefined,
      plan: data.plan as string | undefined,
      mode: data.mode as string | undefined,
    };
  },

  async cloudLogin(demo = true): Promise<CloudStatusResponse> {
    const data = await requestJson<Record<string, unknown>>('/cloud/login', {
      method: 'POST',
      body: JSON.stringify({ demo }),
    });
    const userObj = (data.user ?? data.session ?? data.account) as Record<string, unknown> | undefined;
    return {
      authenticated: Boolean(data.authenticated ?? data.ok ?? true),
      user: userObj
        ? {
            email: (userObj.email ?? 'demo@twinbox.dev') as string,
            name: userObj.name as string | undefined,
            org: (userObj.org ?? data.org ?? 'acme-agents') as string,
            plan: (userObj.plan ?? data.plan ?? 'Cloud Pro (Demo)') as string,
          }
        : {
            email: String(data.email ?? 'demo@twinbox.dev'),
            name: String(data.name ?? 'TwinBox Demo User'),
            org: String(data.org ?? 'acme-agents'),
            plan: String(data.plan ?? 'Cloud Pro (Demo)'),
          },
      plan: String(userObj?.plan ?? data.plan ?? 'Cloud Pro (Demo)'),
    };
  },

  async cloudShare(runId?: string): Promise<CloudShareResponse> {
    const data = await requestJson<Record<string, unknown>>('/cloud/share', {
      method: 'POST',
      body: JSON.stringify({ runId: runId ?? 'latest' }),
    });
    return {
      ok: data.ok !== undefined ? Boolean(data.ok) : !data.requiresLogin,
      requiresLogin: Boolean(data.requiresLogin ?? data.requires_login ?? false),
      url: (data.url ?? data.shareUrl ?? data.share_url ?? data.permalink) as string | undefined,
      shareUrl: (data.shareUrl ?? data.share_url ?? data.url) as string | undefined,
      permalink: (data.permalink ?? data.url ?? data.shareUrl) as string | undefined,
      id: (data.shareId ?? data.id) as string | undefined,
      runId: (data.runId ?? data.run_id ?? runId) as string | undefined,
      message: data.message as string | undefined,
    };
  },

  async getArenaRuns(): Promise<import('../types').ArenaReport[]> {
    const data = await requestJson<{ runs?: import('../types').ArenaReport[] }>('/arena/runs');
    return Array.isArray(data.runs) ? data.runs : [];
  },

  async runArena(payload: {
    demo?: boolean;
    trials?: number;
    concurrency?: number;
    k?: number;
    candidatesPath?: string;
    scenarioPath?: string;
  }): Promise<import('../types').ArenaReport> {
    const data = await requestJson<{ ok?: boolean; report?: import('../types').ArenaReport; error?: string }>(
      '/arena/run',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
    if (!data.report) {
      throw new Error(data.error || 'Arena run failed');
    }
    return data.report;
  },
};

export interface StudioEvent {
  type: 'connected' | 'trace' | 'chaos' | 'policy' | 'snapshot' | 'reset' | 'approval' | 'twin' | 'run' | 'message';
  payload: unknown;
}

export function subscribeEvents(
  onEvent: (event: StudioEvent) => void,
  onStatusChange?: (status: 'connecting' | 'connected' | 'disconnected') => void,
): () => void {
  onStatusChange?.('connecting');
  const es = new EventSource(`${API_BASE}/events`);

  es.onopen = () => {
    onStatusChange?.('connected');
  };

  es.onerror = () => {
    onStatusChange?.('disconnected');
  };

  const handleNamed = (eventType: StudioEvent['type']) => (evt: MessageEvent) => {
    const payload = tryParseJson(evt.data);
    if (eventType === 'connected') {
      onStatusChange?.('connected');
    }
    onEvent({ type: eventType, payload });
  };

  const namedEvents: StudioEvent['type'][] = [
    'connected',
    'trace',
    'chaos',
    'policy',
    'snapshot',
    'reset',
    'approval',
    'twin',
    'run',
  ];

  for (const name of namedEvents) {
    es.addEventListener(name, handleNamed(name));
  }

  es.onmessage = (evt: MessageEvent) => {
    const payload = tryParseJson(evt.data);
    if (payload && typeof payload === 'object' && 'type' in (payload as Record<string, unknown>)) {
      const obj = payload as Record<string, unknown>;
      const t = String(obj.type) as StudioEvent['type'];
      const inner = 'data' in obj ? obj.data : 'payload' in obj ? obj.payload : obj;
      onEvent({ type: namedEvents.includes(t) ? t : 'message', payload: inner });
    } else {
      onEvent({ type: 'message', payload });
    }
  };

  return () => {
    es.close();
  };
}
