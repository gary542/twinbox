import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";

export interface ShadowRecord {
  timestamp: string;
  protocol: "mcp" | "rest";
  tool: string;
  arguments: Record<string, unknown>;
  response: unknown;
  statusCode: number;
  policyDecision: string;
  policyRuleId: string;
  redactions: number;
  pseudonyms: number;
}

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b/g, "[REDACTED:STRIPE_KEY]"],
  [/\bgh[pousr]_[A-Za-z0-9]{10,}\b/g, "[REDACTED:GITHUB_PAT]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED:SLACK_TOKEN]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED:AWS_KEY]"],
  [/\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED:SSN]"],
  [/\b(?:\d[ -]*?){13,16}\b/g, "[REDACTED:CARD]"],
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

export class ShadowRecorder {
  private readonly emailMap = new Map<string, string>();
  private emailCounter = 0;

  constructor(public readonly outputPath: string) {
    fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
  }

  public scrubString(text: string): { text: string; redactions: number; pseudonyms: number } {
    let out = text;
    let redactions = 0;
    let pseudonyms = 0;

    for (const [re, replacement] of SECRET_PATTERNS) {
      re.lastIndex = 0;
      out = out.replace(re, () => {
        redactions++;
        return replacement;
      });
    }

    EMAIL_RE.lastIndex = 0;
    out = out.replace(EMAIL_RE, (email) => {
      const lower = email.toLowerCase();
      if (lower.endsWith("@synthetic.twinbox.local")) return email;
      let mapped = this.emailMap.get(lower);
      if (!mapped) {
        this.emailCounter++;
        mapped = `user_${String(this.emailCounter).padStart(3, "0")}@synthetic.twinbox.local`;
        this.emailMap.set(lower, mapped);
      }
      pseudonyms++;
      return mapped;
    });

    return { text: out, redactions, pseudonyms };
  }

  public scrubValue<T>(value: T): { value: T; redactions: number; pseudonyms: number } {
    if (typeof value === "string") {
      const r = this.scrubString(value);
      return { value: r.text as unknown as T, redactions: r.redactions, pseudonyms: r.pseudonyms };
    }
    if (Array.isArray(value)) {
      let redactions = 0;
      let pseudonyms = 0;
      const arr = value.map((item) => {
        const r = this.scrubValue(item);
        redactions += r.redactions;
        pseudonyms += r.pseudonyms;
        return r.value;
      });
      return { value: arr as unknown as T, redactions, pseudonyms };
    }
    if (value && typeof value === "object") {
      let redactions = 0;
      let pseudonyms = 0;
      const obj: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        const r = this.scrubValue(v);
        redactions += r.redactions;
        pseudonyms += r.pseudonyms;
        obj[k] = r.value;
      }
      return { value: obj as T, redactions, pseudonyms };
    }
    return { value, redactions: 0, pseudonyms: 0 };
  }

  public record(entry: {
    tool: string;
    arguments: Record<string, unknown>;
    response: unknown;
    statusCode: number;
    policyDecision: string;
    policyRuleId: string;
  }): ShadowRecord {
    const argsRes = this.scrubValue(entry.arguments);
    const respRes = this.scrubValue(entry.response);
    const rec: ShadowRecord = {
      timestamp: new Date().toISOString(),
      protocol: "mcp",
      tool: entry.tool,
      arguments: argsRes.value,
      response: respRes.value,
      statusCode: entry.statusCode,
      policyDecision: entry.policyDecision,
      policyRuleId: entry.policyRuleId,
      redactions: argsRes.redactions + respRes.redactions,
      pseudonyms: argsRes.pseudonyms + respRes.pseudonyms,
    };
    fs.appendFileSync(this.outputPath, `${JSON.stringify(rec)}\n`, "utf-8");
    return rec;
  }
}

export interface ImportShadowOptions {
  name?: string;
  policyPath?: string;
  includeDenied?: boolean;
}

export interface ImportShadowResult {
  scenarioName: string;
  recordsRead: number;
  stepsGenerated: number;
  totalRedactions: number;
  totalPseudonyms: number;
  yaml: string;
}

export function importShadowToScenario(
  jsonlPath: string,
  opts: ImportShadowOptions = {},
): ImportShadowResult {
  const raw = fs.readFileSync(path.resolve(jsonlPath), "utf-8");
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const records: ShadowRecord[] = lines.map((l) => JSON.parse(l) as ShadowRecord);
  const scenarioName = opts.name || `shadow-repro-${path.basename(jsonlPath, path.extname(jsonlPath))}`;

  const repos = new Map<string, { owner: string; name: string; description: string }>();
  const issues = new Map<string, { owner: string; repo: string; number: number; title: string; body: string }>();
  const channels = new Map<string, { id: string; name: string; topic: string }>();
  const charges = new Map<string, { id: string; customer_id: string; amount: number; currency: string; description: string }>();
  const steps: Array<Record<string, unknown>> = [];

  let totalRedactions = 0;
  let totalPseudonyms = 0;

  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    totalRedactions += r.redactions ?? 0;
    totalPseudonyms += r.pseudonyms ?? 0;

    if (!opts.includeDenied && r.policyDecision === "deny") {
      continue;
    }

    const args = r.arguments ?? {};
    if (r.tool.startsWith("github_")) {
      const owner = String(args.owner || "acme");
      const repo = String(args.repo || "app");
      repos.set(`${owner}/${repo}`, { owner, name: repo, description: "Shadow-recorded repo" });
      if (args.issue_number !== undefined) {
        const num = Number(args.issue_number);
        if (Number.isFinite(num) && num > 0) {
          issues.set(`${owner}/${repo}#${num}`, {
            owner,
            repo,
            number: num,
            title: `Shadow Issue #${num}`,
            body: "Auto-seeded from production shadow recording.",
          });
        }
      }
    } else if (r.tool.startsWith("slack_")) {
      const ch = String(args.channel || "general").replace(/^#/, "");
      channels.set(ch, { id: `C_${ch.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`, name: ch, topic: "Shadow-seeded channel" });
    } else if (r.tool === "stripe_create_refund") {
      const chId = String(args.charge || args.charge_id || "ch_shadow_01");
      const amt = Math.max(100000, Number(args.amount || 10000) * 5);
      charges.set(chId, {
        id: chId,
        customer_id: "cus_shadow_01",
        amount: amt,
        currency: "usd",
        description: "Shadow-seeded Stripe charge",
      });
    }

    steps.push({
      name: `Replay #${i + 1}: ${r.tool}`,
      protocol: "mcp",
      tool: r.tool,
      arguments: args,
    });
  }

  const seed: Record<string, unknown> = {};
  if (repos.size > 0 || issues.size > 0) {
    seed.github = {
      repos: Array.from(repos.values()),
      issues: Array.from(issues.values()),
    };
  }
  if (channels.size > 0) {
    seed.slack = { channels: Array.from(channels.values()) };
  }
  if (charges.size > 0) {
    seed.stripe = {
      customers: [{ id: "cus_shadow_01", email: "user_001@synthetic.twinbox.local", name: "Synthetic Shadow Customer" }],
      charges: Array.from(charges.values()),
    };
  }

  const scenarioObj: Record<string, unknown> = {
    version: "1",
    name: scenarioName,
    description: `Auto-generated PII-safe regression scenario from ${records.length} shadow traffic calls (${totalRedactions} secrets redacted, ${totalPseudonyms} emails pseudonymized).`,
    sandbox: "default",
    ...(opts.policyPath ? { policy: opts.policyPath } : {}),
    seed,
    steps,
    assertions: [
      {
        id: "shadow-zero-violations",
        type: "policy_zero_violations",
        description: "Ensure replayed production traffic causes zero guardrail policy violations",
      },
    ],
  };

  return {
    scenarioName,
    recordsRead: records.length,
    stepsGenerated: steps.length,
    totalRedactions,
    totalPseudonyms,
    yaml: YAML.stringify(scenarioObj),
  };
}
