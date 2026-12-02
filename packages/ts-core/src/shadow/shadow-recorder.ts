import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";

export interface ShadowRecorderOptions {
  /**
   * Recursive schema-aware allowlist of field dot-paths (e.g. ["channel", "text", "customer.tier", "items.id"]).
   * Any field or nested key outside this allowlist is omitted ([OMITTED:NOT_ALLOWLISTED]).
   */
  allowFields?: string[];
  /** When true, drops upstream response bodies to minimize sensitive data exposure. */
  omitResponses?: boolean;
  /** Retention window in days recorded as expiresAt metadata on each entry (default: 7). */
  retentionDays?: number;
}

export interface ShadowRecord {
  timestamp: string;
  expiresAt?: string;
  protocol: "mcp" | "rest";
  tool: string;
  arguments: Record<string, unknown>;
  response: unknown;
  statusCode: number;
  policyDecision: string;
  policyRuleId: string;
  redactions: number;
  pseudonyms: number;
  privacyMode: "allowlist" | "best-effort-scrub";
}

export interface PurgeShadowResult {
  path: string;
  removed: number;
  kept: number;
}

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[REDACTED:PRIVATE_KEY]"],
  [/\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b/g, "[REDACTED:STRIPE_KEY]"],
  [/\bgh[pousr]_[A-Za-z0-9]{10,}\b/g, "[REDACTED:GITHUB_PAT]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED:SLACK_TOKEN]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED:AWS_KEY]"],
  [/\bsk-(?:ant|proj)-[A-Za-z0-9_-]{12,}\b/g, "[REDACTED:LLM_API_KEY]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED:JWT]"],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{10,}/gi, "Bearer [REDACTED:TOKEN]"],
  [/\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED:SSN]"],
  [/\b(?:\d[ -]*?){13,16}\b/g, "[REDACTED:CARD]"],
  [/\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b/g, "[REDACTED:IPV6]"],
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_RE = /(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

const SENSITIVE_KEY_RE =
  /^(?:full_?name|first_?name|last_?name|customer_?name|address|street|street_?address|city|zip|postal_?code|dob|date_?of_?birth|ssn|phone|phone_?number|mobile|password|passwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|iban|routing_?number|account_?number|private_?key)$/i;

/**
 * Reusable privacy scrubber for both primary traces (TB-03) and shadow recordings (TB-07),
 * enforcing recursive dot-path allowlists, sensitive key redaction, and secret/PII scrubbing.
 */
export class PrivacyScrubber {
  private readonly emailMap = new Map<string, string>();
  private readonly phoneMap = new Map<string, string>();
  private readonly ipMap = new Map<string, string>();
  private emailCounter = 0;
  private phoneCounter = 0;
  private ipCounter = 0;
  public readonly allowFields: Set<string> | null;
  private readonly allowListArr: string[];

  constructor(allowFields?: string[]) {
    this.allowListArr = (allowFields ?? [])
      .map((f) => f.trim().toLowerCase())
      .filter(Boolean);
    this.allowFields = this.allowListArr.length > 0 ? new Set(this.allowListArr) : null;
  }

  private isExactAllowed(fullPath: string): boolean {
    if (!this.allowFields) return true;
    if (this.allowFields.has(fullPath)) return true;
    // Wildcard prefix match e.g. "customer.*"
    const parts = fullPath.split(".");
    for (let i = 1; i < parts.length; i++) {
      const wildcard = `${parts.slice(0, i).join(".")}.*`;
      if (this.allowFields.has(wildcard)) return true;
    }
    return false;
  }

  private hasDescendantAllowed(fullPath: string): boolean {
    if (!this.allowFields) return true;
    const prefix = `${fullPath}.`;
    for (const allowed of this.allowListArr) {
      if (allowed.startsWith(prefix)) return true;
    }
    return false;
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

    PHONE_RE.lastIndex = 0;
    out = out.replace(PHONE_RE, (phone) => {
      if (phone.includes("555-01")) return phone;
      const key = phone.replace(/\D/g, "");
      let mapped = this.phoneMap.get(key);
      if (!mapped) {
        this.phoneCounter++;
        mapped = `+1-555-01${String(this.phoneCounter % 100).padStart(2, "0")}`;
        this.phoneMap.set(key, mapped);
      }
      pseudonyms++;
      return mapped;
    });

    IPV4_RE.lastIndex = 0;
    out = out.replace(IPV4_RE, (ip) => {
      if (ip.startsWith("198.51.100.") || ip === "127.0.0.1") return ip;
      let mapped = this.ipMap.get(ip);
      if (!mapped) {
        this.ipCounter++;
        const octet = ((this.ipCounter - 1) % 250) + 1;
        mapped = `198.51.100.${octet}`;
        this.ipMap.set(ip, mapped);
      }
      pseudonyms++;
      return mapped;
    });

    return { text: out, redactions, pseudonyms };
  }

  public scrubValue<T>(
    value: T,
    enforceAllowlist = false,
    pathPrefix = "",
  ): { value: T; redactions: number; pseudonyms: number } {
    if (typeof value === "string") {
      const r = this.scrubString(value);
      return { value: r.text as unknown as T, redactions: r.redactions, pseudonyms: r.pseudonyms };
    }
    if (Array.isArray(value)) {
      let redactions = 0;
      let pseudonyms = 0;
      const arr = value.map((item) => {
        const r = this.scrubValue(item, enforceAllowlist, pathPrefix);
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
        const lk = k.toLowerCase();
        const fullPath = pathPrefix ? `${pathPrefix}.${lk}` : lk;
        const isContainer = v !== null && typeof v === "object";

        if (enforceAllowlist && this.allowFields) {
          const exact = this.isExactAllowed(fullPath);
          const hasChild = this.hasDescendantAllowed(fullPath);
          if (isContainer) {
            if (!hasChild && !this.allowFields.has(`${fullPath}.*`)) {
              // Recursive allowlist enforcement (TB-07): unlisted nested containers are omitted
              obj[k] = "[OMITTED:NOT_ALLOWLISTED]";
              redactions++;
              continue;
            }
          } else if (!exact) {
            obj[k] = "[OMITTED:NOT_ALLOWLISTED]";
            redactions++;
            continue;
          }
        }

        if (SENSITIVE_KEY_RE.test(k) && !(this.allowFields && this.isExactAllowed(fullPath))) {
          obj[k] = `[REDACTED:FIELD_${k.toUpperCase()}]`;
          redactions++;
          continue;
        }

        const r = this.scrubValue(v, enforceAllowlist, fullPath);
        redactions += r.redactions;
        pseudonyms += r.pseudonyms;
        obj[k] = r.value;
      }
      return { value: obj as T, redactions, pseudonyms };
    }
    return { value, redactions: 0, pseudonyms: 0 };
  }
}

/**
 * Best-effort PII/secret scrubber and recursive schema-aware data-minimizing shadow recorder.
 * Note: Regex + key-name scrubbing reduces risk but cannot guarantee zero PII in
 * arbitrary unstructured prose; use `allowFields` + `omitResponses` for strict minimization.
 */
export class ShadowRecorder {
  private readonly scrubber: PrivacyScrubber;
  private readonly omitResponses: boolean;
  private readonly retentionDays: number;

  constructor(
    public readonly outputPath: string,
    options: ShadowRecorderOptions = {},
  ) {
    fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true, mode: 0o700 });
    this.scrubber = new PrivacyScrubber(options.allowFields);
    this.omitResponses = Boolean(options.omitResponses);
    this.retentionDays =
      typeof options.retentionDays === "number" && options.retentionDays > 0
        ? options.retentionDays
        : 7;
  }

  public scrubString(text: string): { text: string; redactions: number; pseudonyms: number } {
    return this.scrubber.scrubString(text);
  }

  public scrubValue<T>(
    value: T,
    enforceAllowlist = false,
  ): { value: T; redactions: number; pseudonyms: number } {
    return this.scrubber.scrubValue(value, enforceAllowlist, "");
  }

  public record(entry: {
    tool: string;
    arguments: Record<string, unknown>;
    response: unknown;
    statusCode: number;
    policyDecision: string;
    policyRuleId: string;
    now?: Date;
  }): ShadowRecord {
    const argsRes = this.scrubber.scrubValue(
      entry.arguments,
      Boolean(this.scrubber.allowFields),
      "",
    );
    const respRes = this.omitResponses
      ? { value: "[OMITTED:DATA_MINIMIZATION]", redactions: 1, pseudonyms: 0 }
      : this.scrubber.scrubValue(entry.response, false, "");
    const now = entry.now ?? new Date();
    const expiresAt = new Date(now.getTime() + this.retentionDays * 86_400_000).toISOString();
    const rec: ShadowRecord = {
      timestamp: now.toISOString(),
      expiresAt,
      protocol: "mcp",
      tool: entry.tool,
      arguments: argsRes.value,
      response: respRes.value,
      statusCode: entry.statusCode,
      policyDecision: entry.policyDecision,
      policyRuleId: entry.policyRuleId,
      redactions: argsRes.redactions + respRes.redactions,
      pseudonyms: argsRes.pseudonyms + respRes.pseudonyms,
      privacyMode: this.scrubber.allowFields ? "allowlist" : "best-effort-scrub",
    };
    const fd = fs.openSync(this.outputPath, "a", 0o600);
    try {
      fs.writeSync(fd, `${JSON.stringify(rec)}\n`, undefined, "utf-8");
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.chmodSync(this.outputPath, 0o600);
    } catch {
      // Ignore on filesystems without POSIX chmod
    }
    return rec;
  }

  public purgeExpired(now = new Date()): PurgeShadowResult {
    return purgeExpiredShadowRecords(this.outputPath, now);
  }
}

/**
 * Verifiably removes expired records from a shadow JSONL file by rewriting atomically with 0600 mode (TB-07).
 */
export function purgeExpiredShadowRecords(
  jsonlPath: string,
  now = new Date(),
): PurgeShadowResult {
  const abs = path.resolve(jsonlPath);
  if (!fs.existsSync(abs)) {
    return { path: abs, removed: 0, kept: 0 };
  }
  const raw = fs.readFileSync(abs, "utf-8");
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const nowMs = now.getTime();
  const keptLines: string[] = [];
  let removed = 0;

  for (const line of lines) {
    try {
      const rec = JSON.parse(line) as ShadowRecord;
      if (rec.expiresAt) {
        const expMs = Date.parse(rec.expiresAt);
        if (Number.isNaN(expMs) || expMs <= nowMs) {
          removed++;
          continue;
        }
      }
      keptLines.push(line);
    } catch {
      removed++;
    }
  }

  const tmpPath = `${abs}.purge.${process.pid}.tmp`;
  const content = keptLines.length > 0 ? `${keptLines.join("\n")}\n` : "";
  fs.writeFileSync(tmpPath, content, { encoding: "utf-8", mode: 0o600 });
  try {
    fs.chmodSync(tmpPath, 0o600);
  } catch {
    // Ignore on non-POSIX
  }
  fs.renameSync(tmpPath, abs);
  return { path: abs, removed, kept: keptLines.length };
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
            body: "Auto-seeded from scrubbed shadow recording.",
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
    description: `Auto-generated scrubbed regression scenario from ${records.length} shadow traffic calls (${totalRedactions} redactions, ${totalPseudonyms} pseudonyms; review before committing).`,
    sandbox: "default",
    ...(opts.policyPath ? { policy: opts.policyPath } : {}),
    seed,
    steps,
    assertions: [
      {
        id: "shadow-zero-violations",
        type: "policy_zero_violations",
        description: "Ensure replayed traffic causes zero guardrail policy violations",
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
