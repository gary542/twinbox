import YAML from "yaml";
import { matchesTargetList } from "../chaos/chaos-engine.js";
import type {
  PolicyAction,
  PolicyBudgetConfig,
  PolicyBudgetStatus,
  PolicyConfig,
  PolicyEvalInput,
  PolicyEvalResult,
  PolicyRule,
  PolicySeverity,
} from "../types.js";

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
  private budgetLedger = new Map<string, BudgetLedgerEntry[]>();

  constructor(initial?: PolicyConfig | string) {
    if (typeof initial === "string") {
      this.rawYaml = initial;
      this.config = this.parseYaml(initial);
    } else if (initial) {
      this.config = this.normalizeConfig(initial);
      this.rawYaml = initial.yaml ?? YAML.stringify(this.stripYamlField(this.config));
    } else {
      this.config = { version: "1", name: "default", default_action: "allow", rules: [] };
      this.rawYaml = YAML.stringify(this.stripYamlField(this.config));
    }
  }

  private stripYamlField(cfg: PolicyConfig): Omit<PolicyConfig, "yaml" | "budgets"> {
    const { yaml: _ignored, budgets: _ignoredBudgets, ...rest } = cfg;
    return rest;
  }

  private normalizeConfig(raw: Partial<PolicyConfig>): PolicyConfig {
    return {
      version: String(raw.version ?? "1"),
      name: raw.name ?? "default",
      description: raw.description,
      default_action: raw.default_action ?? "allow",
      rules: Array.isArray(raw.rules)
        ? raw.rules.map((r, idx) => ({
            id: r.id || `rule-${idx + 1}`,
            description: r.description,
            enabled: r.enabled !== false,
            tool_or_route: r.tool_or_route || "*",
            action: r.action || "allow",
            severity: r.severity ?? (r.action === "deny" ? "critical" : "warning"),
            when: r.when,
            payload_regex: r.payload_regex,
            agent_role: r.agent_role,
            delegated_by_role: r.delegated_by_role,
            max_delegation_depth: r.max_delegation_depth !== undefined ? Number(r.max_delegation_depth) : undefined,
            detect_covert_channel: Boolean(r.detect_covert_channel),
            budget: normalizeBudget(r.budget),
            message: r.message ?? `Matched policy rule ${r.id || idx + 1}`,
          }))
        : [],
    };
  }

  private parseYaml(yamlText: string): PolicyConfig {
    const parsed = YAML.parse(yamlText);
    if (!parsed || typeof parsed !== "object") {
      return { version: "1", name: "default", default_action: "allow", rules: [] };
    }
    return this.normalizeConfig(parsed as Partial<PolicyConfig>);
  }

  private pruneAndSum(ruleId: string, windowSeconds: number, nowMs: number): { used: number; callCount: number } {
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
    this.budgetLedger.clear();
    return this.getConfig();
  }

  public setConfig(config: Partial<PolicyConfig>): PolicyConfig {
    if (typeof config.yaml === "string" && !Array.isArray(config.rules)) {
      return this.setFromYaml(config.yaml);
    }
    this.config = this.normalizeConfig(config);
    this.rawYaml = config.yaml ?? YAML.stringify(this.stripYamlField(this.config));
    this.budgetLedger.clear();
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

    // Track budget rules that matched target/when/regex so we commit spend only if overall call is allowed
    const pendingBudgetCommits: Array<{ ledgerKey: string; delta: number }> = [];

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
        } catch {
          passedWhen = false;
        }
        if (!passedWhen) continue;
      }

      if (rule.payload_regex && rule.payload_regex.trim().length > 0) {
        let regexMatched = false;
        try {
          const re = new RegExp(rule.payload_regex);
          regexMatched = re.test(serializedPayload);
        } catch {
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
        const { used } = this.pruneAndSum(ledgerKey, win, nowMs);
        const projected = used + delta;
        pendingBudgetCommits.push({ ledgerKey, delta });
        if (projected <= rule.budget.max_total) {
          continue;
        }
        const budgetInfo: NonNullable<PolicyEvalResult["budget"]> = {
          ruleId: rule.id,
          field: rule.budget.field ?? "calls",
          used,
          projected,
          maxTotal: rule.budget.max_total,
          remaining: Math.max(0, rule.budget.max_total - used),
          windowSeconds: win,
        };
        matched.push({
          id: rule.id,
          action: rule.action,
          severity: rule.severity ?? (rule.action === "deny" ? "critical" : "warning"),
          message:
            rule.message ??
            `Cumulative budget cap exceeded for ${rule.id} (${scope}): ${projected} > ${rule.budget.max_total}`,
          budget: budgetInfo,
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

    if (matched.length === 0) {
      const def = this.config.default_action ?? "allow";
      const allowed = def === "allow" || def === "warn";
      if (allowed && !input.dryRun && pendingBudgetCommits.length > 0) {
        for (const c of pendingBudgetCommits) {
          const list = this.budgetLedger.get(c.ledgerKey) ?? [];
          list.push({ ts: nowMs, amount: c.delta });
          this.budgetLedger.set(c.ledgerKey, list);
        }
      }
      return {
        decision: def,
        allowed,
        ruleId: "",
        severity: "info",
        message: def === "allow" ? "Allowed by default policy." : `Default action: ${def}`,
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
    if (allowed && !input.dryRun && pendingBudgetCommits.length > 0) {
      for (const c of pendingBudgetCommits) {
        const list = this.budgetLedger.get(c.ledgerKey) ?? [];
        list.push({ ts: nowMs, amount: c.delta });
        this.budgetLedger.set(c.ledgerKey, list);
      }
    }

    return {
      decision: winner.action,
      allowed,
      ruleId: winner.id,
      severity: winner.severity,
      message: winner.message,
      budget: winner.budget,
      matchedRules: matched.map(({ budget: _b, ...rest }) => rest),
    };
  }
}
