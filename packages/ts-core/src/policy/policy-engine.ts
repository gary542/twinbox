import crypto from "node:crypto";
import YAML from "yaml";
import { matchesTargetList } from "../chaos/chaos-engine.js";
import type {
  BudgetCheckItem,
  DurableBudgetStore,
  PolicyAction,
  PolicyBudgetConfig,
  PolicyBudgetStatus,
  PolicyConfig,
  PolicyEngineOptions,
  PolicyEvalInput,
  PolicyEvalResult,
  PolicyProfile,
  PolicyRule,
  PolicySeverity,
} from "../types.js";

const VALID_ACTIONS = new Set<string>(["allow", "deny", "require_approval", "warn"]);

export function resolvePolicyProfile(explicit?: PolicyProfile): PolicyProfile {
  if (explicit === "production" || explicit === "dev") return explicit;
  const env = (process.env.TWINBOX_PROFILE ?? "").trim().toLowerCase();
  return env === "production" || env === "prod" ? "production" : "dev";
}

const ACTION_PRECEDENCE: Record<PolicyAction, number> = {
  allow: 0,
  warn: 1,
  require_approval: 2,
  deny: 3,
};

// --- Safe expression evaluator (NO eval(), NO Function()) ---

type TokenType =
  | "IDENT"
  | "STRING"
  | "NUMBER"
  | "BOOL"
  | "NULL"
  | "OP"
  | "LPAREN"
  | "RPAREN"
  | "NOT"
  | "AND"
  | "OR"
  | "EOF";

interface Token {
  type: TokenType;
  value: string;
}

function tokenize(expr: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "(") {
      tokens.push({ type: "LPAREN", value: "(" });
      i++;
      continue;
    }
    if (ch === ")") {
      tokens.push({ type: "RPAREN", value: ")" });
      i++;
      continue;
    }
    if (expr.startsWith("&&", i)) {
      tokens.push({ type: "AND", value: "&&" });
      i += 2;
      continue;
    }
    if (expr.startsWith("||", i)) {
      tokens.push({ type: "OR", value: "||" });
      i += 2;
      continue;
    }
    if (
      expr.startsWith(">=", i) ||
      expr.startsWith("<=", i) ||
      expr.startsWith("==", i) ||
      expr.startsWith("!=", i)
    ) {
      tokens.push({ type: "OP", value: expr.slice(i, i + 2) });
      i += 2;
      continue;
    }
    if (ch === ">" || ch === "<") {
      tokens.push({ type: "OP", value: ch });
      i++;
      continue;
    }
    if (ch === "!") {
      tokens.push({ type: "NOT", value: "!" });
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let str = "";
      while (i < expr.length && expr[i] !== quote) {
        if (expr[i] === "\\" && i + 1 < expr.length) {
          i++;
          str += expr[i++];
        } else {
          str += expr[i++];
        }
      }
      if (i < expr.length) i++;
      tokens.push({ type: "STRING", value: str });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "-" && /[0-9]/.test(expr[i + 1] ?? ""))) {
      let num = ch;
      i++;
      while (i < expr.length && /[0-9.]/.test(expr[i])) {
        num += expr[i++];
      }
      tokens.push({ type: "NUMBER", value: num });
      continue;
    }
    if (/[a-zA-Z_$]/.test(ch)) {
      let ident = ch;
      i++;
      while (i < expr.length && /[a-zA-Z0-9_$.-]/.test(expr[i])) {
        ident += expr[i++];
      }
      if (ident === "true" || ident === "false") {
        tokens.push({ type: "BOOL", value: ident });
      } else if (ident === "null") {
        tokens.push({ type: "NULL", value: "null" });
      } else if (ident === "contains" || ident === "startsWith" || ident === "endsWith") {
        tokens.push({ type: "OP", value: ident });
      } else if (ident === "and") {
        tokens.push({ type: "AND", value: "&&" });
      } else if (ident === "or") {
        tokens.push({ type: "OR", value: "||" });
      } else if (ident === "not") {
        tokens.push({ type: "NOT", value: "!" });
      } else {
        tokens.push({ type: "IDENT", value: ident });
      }
      continue;
    }
    throw new Error(`Unexpected character "${ch}" in policy expression: ${expr}`);
  }
  tokens.push({ type: "EOF", value: "" });
  return tokens;
}

function resolvePath(ctx: Record<string, unknown>, dotted: string): unknown {
  const parts = dotted.split(".");
  let cur: unknown = ctx;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== "object") {
      return undefined;
    }
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

export function evaluateSafeExpression(
  expression: string,
  context: Record<string, unknown>,
): boolean {
  const tokens = tokenize(expression);
  let pos = 0;

  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];

  const parseOr = (): boolean => {
    let left = parseAnd();
    while (peek().type === "OR") {
      consume();
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };

  const parseAnd = (): boolean => {
    let left = parseUnary();
    while (peek().type === "AND") {
      consume();
      const right = parseUnary();
      left = left && right;
    }
    return left;
  };

  const parseUnary = (): boolean => {
    if (peek().type === "NOT") {
      consume();
      return !parseUnary();
    }
    if (peek().type === "LPAREN") {
      consume();
      const val = parseOr();
      if (peek().type === "RPAREN") consume();
      return val;
    }
    return parseComparison();
  };

  const parseValue = (): unknown => {
    const tok = consume();
    switch (tok.type) {
      case "STRING":
        return tok.value;
      case "NUMBER":
        return Number(tok.value);
      case "BOOL":
        return tok.value === "true";
      case "NULL":
        return null;
      case "IDENT":
        return resolvePath(context, tok.value);
      default:
        return undefined;
    }
  };

  const parseComparison = (): boolean => {
    const left = parseValue();
    if (peek().type === "OP") {
      const op = consume().value;
      const right = parseValue();
      switch (op) {
        case "==":
          return left === right || String(left) === String(right);
        case "!=":
          return left !== right && String(left) !== String(right);
        case ">":
          return Number(left) > Number(right);
        case ">=":
          return Number(left) >= Number(right);
        case "<":
          return Number(left) < Number(right);
        case "<=":
          return Number(left) <= Number(right);
        case "contains":
          if (typeof left === "string") return left.includes(String(right ?? ""));
          if (Array.isArray(left)) return left.includes(right);
          return false;
        case "startsWith":
          return typeof left === "string" && left.startsWith(String(right ?? ""));
        case "endsWith":
          return typeof left === "string" && left.endsWith(String(right ?? ""));
        default:
          return false;
      }
    }
    return Boolean(left);
  };

  return Boolean(parseOr());
}

interface BudgetLedgerEntry {
  ts: number;
  amount: number;
}

function normalizeBudget(raw?: PolicyBudgetConfig): PolicyBudgetConfig | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const maxTotal = Number(raw.max_total);
  if (!Number.isFinite(maxTotal) || maxTotal < 0) return undefined;
  const windowSec = raw.window_seconds !== undefined ? Number(raw.window_seconds) : 0;
  const scope = raw.scope === "workflow" || raw.scope === "agent" ? raw.scope : "global";
  return {
    field: typeof raw.field === "string" && raw.field.trim().length > 0 ? raw.field.trim() : undefined,
    max_total: maxTotal,
    window_seconds: Number.isFinite(windowSec) && windowSec > 0 ? windowSec : 0,
    scope,
    release_on_upstream_error: Boolean(raw.release_on_upstream_error),
  };
}

export function detectCovertChannel(text: string): { detected: boolean; kind?: string; detail?: string } {
  if (!text) return { detected: false };
  // 1. Zero-width & invisible Unicode steganography (U+200B..U+200D, U+2060, U+FEFF, U+00AD, Tag block U+E0000..U+E007F)
  let invisibleCount = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0x2060 ||
      cp === 0xfeff ||
      cp === 0x00ad ||
      (cp >= 0xe0000 && cp <= 0xe007f)
    ) {
      invisibleCount++;
    }
  }
  if (invisibleCount >= 2) {
    return {
      detected: true,
      kind: "unicode_steganography",
      detail: `Detected ${invisibleCount} invisible/zero-width Unicode steganography characters`,
    };
  }

  // 2. High-entropy opaque covert blob (>= 48 contiguous non-whitespace chars, Shannon entropy >= 4.6 bits/char)
  const tokens = text.split(/[\s"'{}[\],:;]+/);
  for (const tok of tokens) {
    if (tok.length < 48) continue;
    if (tok.startsWith("http://") || tok.startsWith("https://") || tok.startsWith("data:")) continue;
    const freq = new Map<string, number>();
    for (const ch of tok) {
      freq.set(ch, (freq.get(ch) ?? 0) + 1);
    }
    let entropy = 0;
    for (const count of freq.values()) {
      const p = count / tok.length;
      entropy -= p * Math.log2(p);
    }
    if (entropy >= 4.6) {
      return {
        detected: true,
        kind: "high_entropy_covert_blob",
        detail: `Detected high-entropy covert payload token (len=${tok.length}, H=${entropy.toFixed(2)} bits/char)`,
      };
    }
  }
  return { detected: false };
}

export class PolicyEngine {
  private config: PolicyConfig;
  private rawYaml: string;
  private readonly profile: PolicyProfile;
  private budgetStore?: DurableBudgetStore;
  private budgetLedger = new Map<string, BudgetLedgerEntry[]>();
  private seenRequestIds = new Map<string, Set<string>>();

  constructor(initial?: PolicyConfig | string, options?: PolicyEngineOptions) {
    this.profile = resolvePolicyProfile(options?.profile);
    this.budgetStore = options?.budgetStore;

    if (typeof initial === "string") {
      this.rawYaml = initial;
      this.config = this.parseYaml(initial);
    } else if (initial) {
      this.config = this.normalizeConfig(initial);
      this.rawYaml = initial.yaml ?? YAML.stringify(this.stripYamlField(this.config));
    } else {
      if (this.profile === "production") {
        throw new Error(
          "TwinBox production profile requires an explicit policy file or YAML (fail-closed: refusing to start with missing policy)",
        );
      }
      this.config = { version: "1", name: "default", default_action: "allow", rules: [] };
      this.rawYaml = YAML.stringify(this.stripYamlField(this.config));
    }
  }

  public getProfile(): PolicyProfile {
    return this.profile;
  }

  public setBudgetStore(store: DurableBudgetStore | undefined): void {
    this.budgetStore = store;
  }

  public rollbackBudgetRequest(requestId: string): number {
    if (!requestId) return 0;
    if (this.budgetStore) {
      return this.budgetStore.rollbackBudgetRequest(requestId);
    }
    return 0;
  }

  public markBudgetUncertain(requestId: string): number {
    if (!requestId) return 0;
    if (this.budgetStore && typeof this.budgetStore.markBudgetUncertain === "function") {
      return this.budgetStore.markBudgetUncertain(requestId);
    }
    return 0;
  }

  /** Binds an idempotency key to principal, operation, and amount so keys cannot be replayed across different actions (TB-04). */
  public static scopeRequestId(
    rawRequestId: string | undefined,
    agentId: string,
    operation: string,
    delta: number,
  ): string {
    const clean = (rawRequestId ?? "").trim();
    if (!clean) return "";
    return crypto
      .createHash("sha256")
      .update(`${agentId}|${operation}|${delta}|${clean}`, "utf-8")
      .digest("hex")
      .slice(0, 32);
  }

  public shouldReleaseBudgetOnUpstreamError(toolOrRoute: string): boolean {
    for (const r of this.config.rules) {
      if (r.enabled === false || !r.budget) continue;
      if (r.budget.release_on_upstream_error && matchesTargetList(r.tool_or_route, [toolOrRoute])) {
        return true;
      }
    }
    return false;
  }

  private stripYamlField(cfg: PolicyConfig): Omit<PolicyConfig, "yaml" | "budgets"> {
    const { yaml: _ignored, budgets: _ignoredBudgets, ...rest } = cfg;
    return rest;
  }

  private normalizeConfig(raw: Partial<PolicyConfig>): PolicyConfig {
    const strict = this.profile === "production";
    const fallbackDefault: PolicyAction = strict ? "deny" : "allow";

    let defaultAction: PolicyAction = fallbackDefault;
    if (raw.default_action !== undefined && String(raw.default_action).trim() !== "") {
      const candidate = String(raw.default_action).trim();
      if (!VALID_ACTIONS.has(candidate)) {
        if (strict) {
          throw new Error(
            `Invalid policy default_action "${candidate}" in production profile (allowed: allow, deny, require_approval, warn)`,
          );
        }
        defaultAction = "deny";
      } else {
        defaultAction = candidate as PolicyAction;
      }
    }

    if (strict && raw.rules !== undefined && !Array.isArray(raw.rules)) {
      throw new Error("Invalid policy: 'rules' must be a YAML list in production profile");
    }

    const rules: PolicyRule[] = Array.isArray(raw.rules)
      ? raw.rules.map((r, idx) => {
          if (!r || typeof r !== "object") {
            throw new Error(`Invalid policy rule at index ${idx}: expected object`);
          }
          const rawAction = r.action !== undefined ? String(r.action).trim() : "";
          let action: PolicyAction;
          if (!rawAction) {
            if (strict) {
              throw new Error(`Policy rule "${r.id || idx + 1}" missing required 'action' in production profile`);
            }
            action = "allow";
          } else if (!VALID_ACTIONS.has(rawAction)) {
            if (strict) {
              throw new Error(
                `Invalid action "${rawAction}" on policy rule "${r.id || idx + 1}" in production profile`,
              );
            }
            action = "deny";
          } else {
            action = rawAction as PolicyAction;
          }

          if (strict && r.payload_regex && r.payload_regex.trim().length > 0) {
            try {
              new RegExp(r.payload_regex);
            } catch (err) {
              throw new Error(
                `Invalid payload_regex on rule "${r.id || idx + 1}": ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }

          if (strict && r.when && r.when.trim().length > 0) {
            // Validate tokenizer syntax upfront so malformed predicates never fail open
            tokenize(r.when);
          }

          if (strict && r.budget !== undefined) {
            const maxT = Number(r.budget?.max_total);
            if (!r.budget || typeof r.budget !== "object" || !Number.isFinite(maxT) || maxT < 0) {
              throw new Error(`Invalid budget configuration on rule "${r.id || idx + 1}"`);
            }
          }

          return {
            id: r.id || `rule-${idx + 1}`,
            description: r.description,
            enabled: r.enabled !== false,
            tool_or_route: r.tool_or_route || "*",
            action,
            severity: r.severity ?? (action === "deny" ? "critical" : "warning"),
            when: r.when,
            payload_regex: r.payload_regex,
            agent_role: r.agent_role,
            delegated_by_role: r.delegated_by_role,
            max_delegation_depth: r.max_delegation_depth !== undefined ? Number(r.max_delegation_depth) : undefined,
            detect_covert_channel: Boolean(r.detect_covert_channel),
            budget: normalizeBudget(r.budget),
            message: r.message ?? `Matched policy rule ${r.id || idx + 1}`,
          };
        })
      : [];

    return {
      version: String(raw.version ?? "1"),
      name: raw.name ?? "default",
      description: raw.description,
      default_action: defaultAction,
      rules,
    };
  }

  private parseYaml(yamlText: string): PolicyConfig {
    if (!yamlText || !yamlText.trim()) {
      if (this.profile === "production") {
        throw new Error("Empty policy YAML rejected in production profile (fail-closed)");
      }
      return { version: "1", name: "default", default_action: "allow", rules: [] };
    }
    let parsed: unknown;
    try {
      parsed = YAML.parse(yamlText);
    } catch (err) {
      throw new Error(
        `Malformed policy YAML: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      if (this.profile === "production") {
        throw new Error("Policy YAML must parse to a YAML mapping object in production profile");
      }
      return { version: "1", name: "default", default_action: "allow", rules: [] };
    }
    return this.normalizeConfig(parsed as Partial<PolicyConfig>);
  }

  private pruneAndSum(ruleId: string, windowSeconds: number, nowMs: number): { used: number; callCount: number } {
    if (this.budgetStore) {
      return this.budgetStore.getBudgetUsage(ruleId, windowSeconds, nowMs);
    }
    const entries = this.budgetLedger.get(ruleId);
    if (!entries || entries.length === 0) return { used: 0, callCount: 0 };
    const filtered =
      windowSeconds > 0
        ? entries.filter((e) => e.ts >= nowMs - windowSeconds * 1000)
        : entries;
    if (filtered.length !== entries.length) {
      this.budgetLedger.set(ruleId, filtered);
    }
    let used = 0;
    for (const e of filtered) used += e.amount;
    return { used, callCount: filtered.length };
  }

  public resetBudgets(): void {
    this.budgetLedger.clear();
    this.seenRequestIds.clear();
    if (this.budgetStore) {
      this.budgetStore.resetBudgets();
    }
  }

  public getBudgetStatuses(nowMs = Date.now()): PolicyBudgetStatus[] {
    const out: PolicyBudgetStatus[] = [];
    for (const rule of this.config.rules) {
      if (!rule.budget) continue;
      const win = rule.budget.window_seconds ?? 0;
      const { used, callCount } = this.pruneAndSum(rule.id, win, nowMs);
      const maxTotal = rule.budget.max_total;
      const remaining = Math.max(0, maxTotal - used);
      const percentUsed = maxTotal > 0 ? Math.min(100, Math.round((used / maxTotal) * 1000) / 10) : 100;
      out.push({
        ruleId: rule.id,
        toolOrRoute: rule.tool_or_route,
        field: rule.budget.field ?? "calls",
        used,
        maxTotal,
        remaining,
        windowSeconds: win,
        callCount,
        percentUsed,
        action: rule.action,
      });
    }
    return out;
  }

  public getConfig(): PolicyConfig {
    return {
      ...this.config,
      yaml: this.rawYaml,
      rules: this.config.rules.map((r) => ({ ...r, budget: r.budget ? { ...r.budget } : undefined })),
      budgets: this.getBudgetStatuses(),
    };
  }

  public getRawYaml(): string {
    return this.rawYaml;
  }

  public setFromYaml(yamlText: string): PolicyConfig {
    this.config = this.parseYaml(yamlText);
    this.rawYaml = yamlText;
    this.resetBudgets();
    return this.getConfig();
  }

  public setConfig(config: Partial<PolicyConfig>): PolicyConfig {
    if (typeof config.yaml === "string" && !Array.isArray(config.rules)) {
      return this.setFromYaml(config.yaml);
    }
    this.config = this.normalizeConfig(config);
    this.rawYaml = config.yaml ?? YAML.stringify(this.stripYamlField(this.config));
    this.resetBudgets();
    return this.getConfig();
  }

  public evaluate(input: PolicyEvalInput): PolicyEvalResult {
    const nowMs = input.nowMs ?? Date.now();
    const candidates: string[] = [];
    if (input.toolOrRoute) candidates.push(input.toolOrRoute);
    if (input.tool) candidates.push(input.tool);
    if (input.route) candidates.push(input.route);
    if (input.method && input.route) {
      candidates.push(`${input.method.toUpperCase()} ${input.route}`);
    }

    const args = input.args ?? (typeof input.payload === "object" && input.payload !== null
      ? (input.payload as Record<string, unknown>)
      : {});
    const serializedPayload =
      typeof input.payload === "string"
        ? input.payload
        : JSON.stringify({ args, payload: input.payload ?? {} });

    const agentId = input.agentId || "default";
    const agentRole = input.agentRole || "";
    const delegatorId = input.delegatorId || "";
    const delegatorRole = input.delegatorRole || "";
    const delegationDepth = Number.isFinite(input.delegationDepth)
      ? Number(input.delegationDepth)
      : delegatorId || delegatorRole
        ? 1
        : 0;
    const workflowId = input.workflowId || "default";

    const exprContext: Record<string, unknown> = {
      args,
      payload: input.payload ?? args,
      route: input.route ?? input.toolOrRoute ?? "",
      tool: input.tool ?? input.toolOrRoute ?? "",
      method: input.method ?? "",
      twin: input.twin ?? "",
      agent: { id: agentId, role: agentRole },
      delegator: { id: delegatorId, role: delegatorRole },
      delegation_depth: delegationDepth,
      workflow_id: workflowId,
    };

    const matched: Array<{
      id: string;
      action: PolicyAction;
      severity: PolicySeverity;
      message: string;
      budget?: PolicyEvalResult["budget"];
    }> = [];

    // Collect budget rules that matched non-budget predicates so we atomically check & reserve
    // only after verifying no static rule already blocks the call.
    const budgetCandidates: Array<{
      rule: PolicyRule;
      scope: string;
      item: BudgetCheckItem;
    }> = [];

    for (const rule of this.config.rules) {
      if (rule.enabled === false) continue;
      if (!matchesTargetList(rule.tool_or_route, candidates)) continue;

      if (rule.agent_role && rule.agent_role.trim().length > 0) {
        if (!agentRole || !matchesTargetList(rule.agent_role, [agentRole])) continue;
      }

      if (rule.delegated_by_role && rule.delegated_by_role.trim().length > 0) {
        if (!delegatorRole || !matchesTargetList(rule.delegated_by_role, [delegatorRole])) continue;
      }

      if (typeof rule.max_delegation_depth === "number" && rule.max_delegation_depth > 0) {
        if (delegationDepth <= rule.max_delegation_depth) continue;
      }

      if (rule.detect_covert_channel) {
        const covert = detectCovertChannel(serializedPayload);
        if (!covert.detected) continue;
      }

      if (rule.when && rule.when.trim().length > 0) {
        let passedWhen = false;
        try {
          passedWhen = evaluateSafeExpression(rule.when, exprContext);
        } catch (err) {
          if (this.profile === "production") {
            return {
              decision: "deny",
              allowed: false,
              ruleId: "policy_eval_error",
              severity: "critical",
              message: `Fail-closed: error evaluating 'when' on rule "${rule.id}": ${err instanceof Error ? err.message : String(err)}`,
              matchedRules: [],
            };
          }
          passedWhen = false;
        }
        if (!passedWhen) continue;
      }

      if (rule.payload_regex && rule.payload_regex.trim().length > 0) {
        let regexMatched = false;
        try {
          const re = new RegExp(rule.payload_regex);
          regexMatched = re.test(serializedPayload);
        } catch (err) {
          if (this.profile === "production") {
            return {
              decision: "deny",
              allowed: false,
              ruleId: "policy_eval_error",
              severity: "critical",
              message: `Fail-closed: invalid payload_regex on rule "${rule.id}": ${err instanceof Error ? err.message : String(err)}`,
              matchedRules: [],
            };
          }
          regexMatched = false;
        }
        if (!regexMatched) continue;
      }

      if (rule.budget) {
        const win = rule.budget.window_seconds ?? 0;
        const deltaRaw = rule.budget.field ? resolvePath(exprContext, rule.budget.field) : 1;
        const delta = Number(deltaRaw);
        if (!Number.isFinite(delta) || delta <= 0) {
          continue;
        }
        const scope = rule.budget.scope ?? "global";
        const ledgerKey =
          scope === "workflow"
            ? `${rule.id}::wf::${workflowId}`
            : scope === "agent"
              ? `${rule.id}::ag::${agentId}`
              : rule.id;
        budgetCandidates.push({
          rule,
          scope,
          item: {
            ruleId: rule.id,
            ledgerKey,
            delta,
            maxTotal: rule.budget.max_total,
            windowSeconds: win,
          },
        });
        continue;
      }

      // When human approval was already granted (post-approval re-eval), treat require_approval
      // static rules as satisfied while STILL enforcing all deny rules and budget caps (TB-04).
      if (input.approved && rule.action === "require_approval") {
        matched.push({
          id: rule.id,
          action: "allow",
          severity: "info",
          message: `Approved by human operator (${rule.id})`,
        });
        continue;
      }

      matched.push({
        id: rule.id,
        action: rule.action,
        severity: rule.severity ?? (rule.action === "deny" ? "critical" : "warning"),
        message: rule.message ?? `Policy rule ${rule.id} triggered (${rule.action})`,
      });
    }

    // Determine provisional static outcome before touching budget ledger
    let staticWinner: (typeof matched)[number] | undefined;
    for (const m of matched) {
      if (!staticWinner || ACTION_PRECEDENCE[m.action] > ACTION_PRECEDENCE[staticWinner.action]) {
        staticWinner = m;
      }
    }
    const defaultAction = this.config.default_action ?? (this.profile === "production" ? "deny" : "allow");
    const provisionalDecision: PolicyAction = staticWinner ? staticWinner.action : defaultAction;
    const provisionallyAllowed = provisionalDecision === "allow" || provisionalDecision === "warn";

    // Bind idempotency requestId strictly to principal + operation + total budget delta (TB-04)
    const opKey = input.toolOrRoute ?? input.tool ?? input.route ?? "";
    const totalDelta = budgetCandidates.reduce((acc, b) => acc + b.item.delta, 0);
    const scopedRequestId = PolicyEngine.scopeRequestId(input.requestId, agentId, opKey, totalDelta);

    // Atomically check & reserve budgets ONLY when the call is not already blocked by a static/default rule
    if (provisionallyAllowed && budgetCandidates.length > 0) {
      if (this.budgetStore) {
        try {
          const reserveRes = this.budgetStore.tryReserveBudgets(
            budgetCandidates.map((b) => b.item),
            nowMs,
            scopedRequestId,
            Boolean(input.dryRun),
          );
          if (!reserveRes.allowed && reserveRes.exceeded) {
            const ex = reserveRes.exceeded;
            const cand = budgetCandidates.find((b) => b.rule.id === ex.ruleId) ?? budgetCandidates[0];
            matched.push({
              id: cand.rule.id,
              action: cand.rule.action,
              severity: cand.rule.severity ?? (cand.rule.action === "deny" ? "critical" : "warning"),
              message:
                cand.rule.message ??
                `Cumulative budget cap exceeded for ${cand.rule.id} (${cand.scope}): ${ex.projected} > ${ex.maxTotal}`,
              budget: {
                ruleId: cand.rule.id,
                field: cand.rule.budget?.field ?? "calls",
                used: ex.used,
                projected: ex.projected,
                maxTotal: ex.maxTotal,
                remaining: ex.remaining,
                windowSeconds: ex.windowSeconds,
              },
            });
          }
        } catch (err) {
          return {
            decision: "deny",
            allowed: false,
            ruleId: "budget_store_error",
            severity: "critical",
            message: `Fail-closed: durable budget ledger error: ${err instanceof Error ? err.message : String(err)}`,
            matchedRules: [],
          };
        }
      } else {
        // In-memory ledger path (with principal/operation-scoped idempotency deduplication)
        const reqId = scopedRequestId;
        let allDedup = false;
        if (reqId) {
          allDedup = budgetCandidates.every((c) => this.seenRequestIds.get(c.item.ledgerKey)?.has(reqId));
        }
        if (!allDedup) {
          let exceededCand: (typeof budgetCandidates)[number] | undefined;
          let exceededUsed = 0;
          for (const c of budgetCandidates) {
            const { used } = this.pruneAndSum(c.item.ledgerKey, c.item.windowSeconds, nowMs);
            if (used + c.item.delta > c.item.maxTotal) {
              exceededCand = c;
              exceededUsed = used;
              break;
            }
          }
          if (exceededCand) {
            const projected = exceededUsed + exceededCand.item.delta;
            matched.push({
              id: exceededCand.rule.id,
              action: exceededCand.rule.action,
              severity: exceededCand.rule.severity ?? (exceededCand.rule.action === "deny" ? "critical" : "warning"),
              message:
                exceededCand.rule.message ??
                `Cumulative budget cap exceeded for ${exceededCand.rule.id} (${exceededCand.scope}): ${projected} > ${exceededCand.item.maxTotal}`,
              budget: {
                ruleId: exceededCand.rule.id,
                field: exceededCand.rule.budget?.field ?? "calls",
                used: exceededUsed,
                projected,
                maxTotal: exceededCand.item.maxTotal,
                remaining: Math.max(0, exceededCand.item.maxTotal - exceededUsed),
                windowSeconds: exceededCand.item.windowSeconds,
              },
            });
          } else if (!input.dryRun) {
            for (const c of budgetCandidates) {
              const list = this.budgetLedger.get(c.item.ledgerKey) ?? [];
              list.push({ ts: nowMs, amount: c.item.delta });
              this.budgetLedger.set(c.item.ledgerKey, list);
              if (reqId) {
                let s = this.seenRequestIds.get(c.item.ledgerKey);
                if (!s) {
                  s = new Set<string>();
                  this.seenRequestIds.set(c.item.ledgerKey, s);
                }
                s.add(reqId);
              }
            }
          }
        }
      }
    }

    if (matched.length === 0) {
      const allowed = defaultAction === "allow" || defaultAction === "warn";
      return {
        decision: defaultAction,
        allowed,
        ruleId: defaultAction === "deny" ? "default_deny" : "",
        severity: defaultAction === "deny" ? "critical" : "info",
        message:
          defaultAction === "allow"
            ? "Allowed by default policy."
            : defaultAction === "deny"
              ? "Denied by default_action: deny (production fail-closed policy)."
              : `Default action: ${defaultAction}`,
        budgetRequestKey: scopedRequestId || undefined,
        matchedRules: [],
      };
    }

    // Highest precedence wins: deny > require_approval > warn > allow
    let winner = matched[0];
    for (const m of matched) {
      if (ACTION_PRECEDENCE[m.action] > ACTION_PRECEDENCE[winner.action]) {
        winner = m;
      }
    }

    const allowed = winner.action === "allow" || winner.action === "warn";

    return {
      decision: winner.action,
      allowed,
      ruleId: winner.id,
      severity: winner.severity,
      message: winner.message,
      budgetRequestKey: scopedRequestId || undefined,
      budget: winner.budget,
      matchedRules: matched.map(({ budget: _b, ...rest }) => rest),
    };
  }
}
