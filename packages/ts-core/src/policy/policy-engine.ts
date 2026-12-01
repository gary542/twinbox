import YAML from "yaml";
import { matchesTargetList } from "../chaos/chaos-engine.js";
import type {
  PolicyAction,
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

export class PolicyEngine {
  private config: PolicyConfig;
  private rawYaml: string;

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

  private stripYamlField(cfg: PolicyConfig): Omit<PolicyConfig, "yaml"> {
    const { yaml: _ignored, ...rest } = cfg;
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

  public getConfig(): PolicyConfig {
    return {
      ...this.config,
      yaml: this.rawYaml,
      rules: this.config.rules.map((r) => ({ ...r })),
    };
  }

  public getRawYaml(): string {
    return this.rawYaml;
  }

  public setFromYaml(yamlText: string): PolicyConfig {
    this.config = this.parseYaml(yamlText);
    this.rawYaml = yamlText;
    return this.getConfig();
  }

  public setConfig(config: Partial<PolicyConfig>): PolicyConfig {
    if (typeof config.yaml === "string" && !Array.isArray(config.rules)) {
      return this.setFromYaml(config.yaml);
    }
    this.config = this.normalizeConfig(config);
    this.rawYaml = config.yaml ?? YAML.stringify(this.stripYamlField(this.config));
    return this.getConfig();
  }

  public evaluate(input: PolicyEvalInput): PolicyEvalResult {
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

    const exprContext: Record<string, unknown> = {
      args,
      payload: input.payload ?? args,
      route: input.route ?? input.toolOrRoute ?? "",
      tool: input.tool ?? input.toolOrRoute ?? "",
      method: input.method ?? "",
      twin: input.twin ?? "",
    };

    const matched: Array<{
      id: string;
      action: PolicyAction;
      severity: PolicySeverity;
      message: string;
    }> = [];

    for (const rule of this.config.rules) {
      if (rule.enabled === false) continue;
      if (!matchesTargetList(rule.tool_or_route, candidates)) continue;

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

      matched.push({
        id: rule.id,
        action: rule.action,
        severity: rule.severity ?? (rule.action === "deny" ? "critical" : "warning"),
        message: rule.message ?? `Policy rule ${rule.id} triggered (${rule.action})`,
      });
    }

    if (matched.length === 0) {
      const def = this.config.default_action ?? "allow";
      return {
        decision: def,
        allowed: def === "allow" || def === "warn",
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

    return {
      decision: winner.action,
      allowed: winner.action === "allow" || winner.action === "warn",
      ruleId: winner.id,
      severity: winner.severity,
      message: winner.message,
      matchedRules: matched,
    };
  }
}
